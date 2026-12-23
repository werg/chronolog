/**
 * Anchored release-channel observation profile (`chronolog-release-observation/v1`,
 * docs/SOVEREIGN_UPDATES.md §5.1).
 *
 * Bridges Chronolog's offline finality certificates (`chronolog-finality-certificate/v2`) and
 * verified page observations (`chronolog-page-observation/v1`) for Release Channel Logs:
 *
 * 1. `finalityCertRef` proves that the source log's `domain` (`release`) reached a finalized cut
 *    at `domainCutThroughMs` anchored to `authorityCutThroughMs` under the source's own finality
 *    verifier, and commits to the exact accepted fact-id set (`decided.accepted`).
 * 2. `observationCertRef` (`release-replay/v1` or `release-proof/v1`) proves that evaluating the
 *    pure `releases` projection (`projectionProgramRef`, zero `chronolog:derive` or foreign
 *    imports) over those exact accepted facts yields `viewRoot` for `viewName`.
 *
 * Trust boundary (explicit):
 * - View *computation* from finalized facts is zero-trust (even a compromised quorum cannot certify
 *   a fraudulent `viewRoot` that does not follow deterministically from valid signed facts).
 * - *Completeness* of the finalized cut relies on the source log's settlement/finality verifier
 *   (e.g. M-of-N `anchor-quorum`); equivocation or withheld facts remain challengeable by relaying
 *   missing signed facts.
 */
import { utf8 } from '@chronolog/canonical'
import { decodeKernelCbor } from '@chronolog/kernel'
import { canonicalJson, throwHostFault, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, computeCasHash, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { ReducerSandbox } from '@chronolog/materializer'
import { readFinalityCertificate, verifyFinalityCertificate, type FinalityCertificate, type FinalityVerdict } from './finality-certificate.js'
import type {
  PageObservationPacket,
  PageReplayCertificate,
  PageProofCertificate,
  PageSequenceReplayCertificate,
} from './page-observation.js'
import { createExportedViewCutObservation, type ExportedViewCut } from './log-signatures.js'
import { buildProllyTree } from '@chronolog/prolly'
import type { ReleaseEvidence } from './release-track.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'

export const RELEASE_OBSERVATION_FORMAT = 'chronolog-release-observation/v1' as const

export interface ReleaseObservationCertificate {
  readonly format: typeof RELEASE_OBSERVATION_FORMAT
  readonly sourceLogId: string
  readonly domain: string
  readonly viewName: string
  readonly viewRoot: string
  readonly cutTimeMs: number
  readonly profile: 'release-replay/v1' | 'release-proof/v1'
  /** CAS ref of `chronolog-finality-certificate/v2` for `domain` (which chains to authority). */
  readonly finalityCertRef: string
  /** CAS ref of the underlying `chronolog-page-observation/v1` replay or proof certificate. */
  readonly observationCertRef: string
  /** CAS ref of the pinned pure projection program (`chronolog/release-channel`). */
  readonly projectionProgramRef: string
  readonly authorityCutThroughMs: number
  readonly domainCutThroughMs: number
  readonly coverageCount: number
  /** Prolly root of the finalized accepted fact ids (`finalityCert.decided.accepted`). */
  readonly acceptedFactsRoot: string
}

export interface ReleaseObservationVerificationResult {
  readonly valid: boolean
  readonly reason?: string
  readonly certificate?: ReleaseObservationCertificate
  readonly cut?: ExportedViewCut
}

const HEX64 = /^[0-9a-f]{64}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u

function readJsonNode<T>(bytes: Uint8Array): T {
  return JSON.parse(new TextDecoder().decode(bytes)) as T
}

/** Store a `ReleaseObservationCertificate` in public CAS and return its ref and matching `ExportedViewCut`. */
export async function putReleaseObservationCertificate(
  cas: ContentAddressedStore,
  cert: ReleaseObservationCertificate,
): Promise<{ readonly certificateRef: string; readonly cut: ExportedViewCut }> {
  if (cert.format !== RELEASE_OBSERVATION_FORMAT) throw new Error('RELEASE_OBSERVATION_FORMAT_INVALID')
  const projection = { kind: 'query', topic: 'releases', input: { kind: 'stream', stream: cert.viewName } } as const
  if (releaseProjectionRef(projection) === cert.projectionProgramRef) await cas.put(utf8(canonicalJson(projection)), [], 'public')
  const links = [
    parseCasRef(cert.finalityCertRef),
    parseCasRef(cert.observationCertRef),
    parseCasRef(cert.projectionProgramRef),
  ].sort()
  const hash = await cas.put(utf8(canonicalJson(cert as unknown as JsonValue)), links, 'public')
  const certificateRef = casRef(hash)
  const cut = createExportedViewCutObservation(
    {
      logId: cert.sourceLogId,
      domain: cert.domain,
      viewName: cert.viewName,
      cutTimeMs: cert.cutTimeMs,
      viewRoot: cert.viewRoot,
    },
    {
      certificateRef,
      profile: cert.profile,
      finalityCertRef: cert.finalityCertRef,
      projectionProgramRef: cert.projectionProgramRef,
      authorityCutThroughMs: cert.authorityCutThroughMs,
      domainCutThroughMs: cert.domainCutThroughMs,
      coverageCount: cert.coverageCount,
    },
  )
  return { certificateRef, cut }
}

/**
 * Verify a `chronolog-release-observation/v1` certificate from CAS:
 *  1. Verifies the `chronolog-finality-certificate/v2` (and its chained authority finality cert),
 *     checking sourceLogId, domain, cut timestamps, and `acceptedFactsRoot`.
 *  2. Verifies the underlying `chronolog-page-observation/v1` packet (replay or RISC Zero proof),
 *     ensuring the projection outputs `viewRoot` for `viewName` and covers the complete finalized
 *     accepted fact set committed by the finality certificate.
 *  3. If an `expectedCut` (`ExportedViewCut`) is supplied, checks every header field matches.
 */
export async function verifyReleaseObservation(
  cas: ContentAddressedStore,
  certificateRef: string,
  options: {
    readonly sandbox?: ReducerSandbox
    readonly expectedCut?: ExportedViewCut
    readonly expectedSourceLogId?: string
    readonly expectedViewName?: string
  } = {},
): Promise<ReleaseObservationVerificationResult> {
  if (!CAS_REF.test(certificateRef)) return { valid: false, reason: 'invalid certificateRef' }
  const certNode = await cas.get(parseCasRef(certificateRef), 'public')
  if (certNode === null) return { valid: false, reason: 'release observation certificate missing from CAS' }

  let cert: ReleaseObservationCertificate
  try {
    cert = readJsonNode<ReleaseObservationCertificate>(certNode.bytes)
  } catch {
    return { valid: false, reason: 'malformed release observation JSON' }
  }
  if (
    cert === null
    || typeof cert !== 'object'
    || cert.format !== RELEASE_OBSERVATION_FORMAT
    || !HEX64.test(cert.sourceLogId)
    || !HEX64.test(cert.viewRoot)
    || !CAS_REF.test(cert.acceptedFactsRoot)
    || typeof cert.domain !== 'string' || cert.domain.length === 0 || cert.domain === AUTHORITY_DOMAIN
    || typeof cert.viewName !== 'string' || cert.viewName.length === 0
    || (cert.profile !== 'release-replay/v1' && cert.profile !== 'release-proof/v1')
    || !CAS_REF.test(cert.finalityCertRef)
    || !CAS_REF.test(cert.observationCertRef)
    || !CAS_REF.test(cert.projectionProgramRef)
    || !Number.isSafeInteger(cert.cutTimeMs) || cert.cutTimeMs < 0
    || !Number.isSafeInteger(cert.authorityCutThroughMs) || cert.authorityCutThroughMs < 0
    || !Number.isSafeInteger(cert.domainCutThroughMs) || cert.domainCutThroughMs < 0
    || cert.cutTimeMs !== cert.domainCutThroughMs
    || !Number.isSafeInteger(cert.coverageCount) || cert.coverageCount < 0
  ) {
    return { valid: false, reason: 'invalid release observation fields' }
  }
  if (options.expectedSourceLogId !== undefined && cert.sourceLogId !== options.expectedSourceLogId) {
    return { valid: false, reason: 'sourceLogId mismatch' }
  }
  if (options.expectedViewName !== undefined && cert.viewName !== options.expectedViewName) {
    return { valid: false, reason: 'viewName mismatch' }
  }
  if (options.expectedCut !== undefined) {
    const ec = options.expectedCut
    if (
      ec.v !== 2
      || ec.auth.kind !== 'observation'
      || ec.logId !== cert.sourceLogId
      || ec.domain !== cert.domain
      || ec.viewName !== cert.viewName
      || ec.viewRoot !== cert.viewRoot
      || ec.cutTimeMs !== cert.cutTimeMs
      || ec.auth.certificateRef !== certificateRef
      || ec.auth.profile !== cert.profile
      || ec.auth.finalityCertRef !== cert.finalityCertRef
      || ec.auth.projectionProgramRef !== cert.projectionProgramRef
      || ec.auth.authorityCutThroughMs !== cert.authorityCutThroughMs
      || ec.auth.domainCutThroughMs !== cert.domainCutThroughMs
      || ec.auth.coverageCount !== cert.coverageCount
    ) {
      return { valid: false, reason: 'release observation does not match expected ExportedViewCut' }
    }
  }

  // 1. Verify the domain's finality certificate (`chronolog-finality-certificate/v2`).
  let finCert: FinalityCertificate
  let finVerified: FinalityVerdict
  let authFin: FinalityCertificate
  try {
    finCert = await readFinalityCertificate(cas, cert.finalityCertRef)
    finVerified = await verifyFinalityCertificate(finCert, cas)
    if (finCert.authority === null) return { valid: false, reason: 'missing chained authority finality certificate' }
    authFin = await readFinalityCertificate(cas, finCert.authority)
  } catch (error) {
    throwHostFault(error)
    return { valid: false, reason: `finality certificate invalid: ${String(error)}` }
  }
  const genesis = await cas.get(parseCasRef(finCert.genesis), 'public')
  if (!genesis || (decodeKernelCbor(genesis.bytes) as { logId: string }).logId !== cert.sourceLogId || finCert.domain !== cert.domain) {
    return { valid: false, reason: 'finality certificate source/domain mismatch' }
  }
  if (finCert.cut.lane !== 'authored-order' || finCert.cut.finalThroughMs !== cert.domainCutThroughMs) {
    return { valid: false, reason: 'finality certificate cut mismatch' }
  }
  if (finCert.decided.accepted !== cert.acceptedFactsRoot) {
    return { valid: false, reason: 'finality accepted facts root mismatch' }
  }
  if (finCert.decided.count.accepted !== cert.coverageCount) {
    return { valid: false, reason: 'finality accepted count does not match coverageCount' }
  }
  if (authFin.cut.lane !== 'authored-order' || authFin.cut.finalThroughMs !== cert.authorityCutThroughMs) {
    return { valid: false, reason: 'authority finality cut mismatch' }
  }

  // 2. Verify the underlying `chronolog-page-observation/v1` packet (replay or proof).
  const obsRoot = parseCasRef(cert.observationCertRef)
  const obsNode = await cas.get(obsRoot, 'public')
  if (obsNode === null) return { valid: false, reason: 'observation certificate missing from CAS' }
  const obsCert = readJsonNode<PageReplayCertificate | PageProofCertificate | PageSequenceReplayCertificate>(obsNode.bytes)
  const subgraph = await cas.collectSubgraph([obsRoot], {
    allowedPartition: 'public',
    maxNodes: 32_768,
    maxBytes: 64 * 1024 * 1024,
  })
  const packet: PageObservationPacket = {
    certificate: obsCert,
    nodes: subgraph.map(n => ({ hash: n.hash, bytes: n.bytes })),
  }
  // The passive SDK must not load a reducer sandbox until a replay is requested.
  const { verifyPageObservation } = await import('./page-observation.js')
  const verdict = await verifyPageObservation(packet, {
    ...(options.sandbox !== undefined ? { sandbox: options.sandbox } : {}),
  })
  if (verdict.source !== cert.sourceLogId || verdict.domain !== cert.domain) {
    return { valid: false, reason: 'observation source/domain mismatch' }
  }
  if (releaseProjectionRef(verdict.projection) !== cert.projectionProgramRef) {
    return { valid: false, reason: 'release projection mismatch' }
  }
  // Ensure profile consistency
  if (cert.profile === 'release-replay/v1' && verdict.evidence !== 'replay') {
    return { valid: false, reason: 'expected replay evidence for release-replay/v1' }
  }
  if (cert.profile === 'release-proof/v1' && verdict.evidence !== 'page-proof') {
    return { valid: false, reason: 'expected page-proof evidence for release-proof/v1' }
  }
  // Only the canonical releases stream query can attest this view. Rebuild the same
  // order-keyed tree as publishStreamCutQuorum, independently of the publisher.
  const projection = { kind: 'query', topic: 'releases', input: { kind: 'stream', stream: cert.viewName } } as const
  if (releaseProjectionRef(projection) !== cert.projectionProgramRef) {
    return { valid: false, reason: 'unexpected release stream query' }
  }
  const val = verdict.result.value as { viewName?: unknown; entries?: unknown } | null
  if (!verdict.result.present || val?.viewName !== cert.viewName || !Array.isArray(val.entries)) {
    return { valid: false, reason: 'observation stream mismatch' }
  }
  const items = new Map<string, Uint8Array>()
  for (const pair of val.entries) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string' || items.has(pair[0])) {
      return { valid: false, reason: 'invalid release entry' }
    }
    items.set(pair[0], utf8(canonicalJson(pair[1] as JsonValue)))
  }
  const root = await buildProllyTree(new ContentAddressedStore({ store: new MemoryBytesStore() }),
    [...items].map(([key, value]) => ({ key: utf8(key), value })), { keyMode: 'order-keyed', domain: 'export:' + cert.viewName })
  if (root !== cert.viewRoot) return { valid: false, reason: 'observation result viewRoot mismatch' }

  // 3. Verify complete coverage: the observation's covered domain facts must include every
  // finalized accepted fact committed by the finality certificate.
  // Plain replay includes the authority facts too. Sequence replay and proofs cover the domain alone.
  const expected = new Set(finVerified.decided.accepted)
  if (obsCert.page.profile === 'page-replay/v1') {
    const authority = await verifyFinalityCertificate(authFin, cas)
    for (const id of authority.decided.accepted) expected.add(id)
  }
  const covered = new Set(verdict.coverage.ids)
  if (covered.size !== expected.size || [...expected].some(id => !covered.has(id))) {
    return { valid: false, reason: 'observation coverage differs from finalized facts' }
  }

  const cut = createExportedViewCutObservation(
    {
      logId: cert.sourceLogId,
      domain: cert.domain,
      viewName: cert.viewName,
      cutTimeMs: cert.cutTimeMs,
      viewRoot: cert.viewRoot,
    },
    {
      certificateRef,
      profile: cert.profile,
      finalityCertRef: cert.finalityCertRef,
      projectionProgramRef: cert.projectionProgramRef,
      authorityCutThroughMs: cert.authorityCutThroughMs,
      domainCutThroughMs: cert.domainCutThroughMs,
      coverageCount: cert.coverageCount,
    },
  )
  return { valid: true, certificate: cert, cut }
}


/** Pin the normalized projection actually evaluated by verifyPageObservation. */
export function releaseProjectionRef(projection: PageObservationPacket['certificate']['projection']): string {
  return casRef(computeCasHash(utf8(canonicalJson(projection as unknown as JsonValue))))
}

/** A signed assertion carries its own closed evidence so replay never consults a live source. */
export async function collectReleaseEvidence(cas: ContentAddressedStore, ref: string): Promise<ReleaseEvidence> {
  const nodes = await cas.collectSubgraph([parseCasRef(ref)], {
    allowedPartition: 'public', maxNodes: 32768, maxBytes: 64 * 1024 * 1024,
  })
  return { ref, nodes: nodes.map(({ hash, bytes }) => ({ hash, bytes })) }
}

export async function verifyReleaseEvidence(evidence: ReleaseEvidence, logId: string, cut?: ExportedViewCut): Promise<number | null> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await cas.putManyVerified(evidence.nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
  if (cut) {
    const obs = await verifyReleaseObservation(cas, evidence.ref, { expectedCut: cut })
    return obs.valid ? cut.cutTimeMs : null
  }
  const cert = await readFinalityCertificate(cas, evidence.ref)
  if (cert.domain !== AUTHORITY_DOMAIN || cert.cut.lane !== 'authored-order') return null
  const genesis = await cas.get(parseCasRef(cert.genesis), 'public')
  if (!genesis || (decodeKernelCbor(genesis.bytes) as { logId: string }).logId !== logId) return null
  await verifyFinalityCertificate(cert, cas)
  return cert.cut.finalThroughMs
}
