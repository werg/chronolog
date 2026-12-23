import { isBatch } from './batch-config.js'
import { exactNames, needsTrackedBindingSync, syncTrackedBinding } from './release-migration.js'
/**
 * Verified observations of a page log (docs/PAGE_OBSERVATIONS.md): a result bound to an exact set of
 * signed facts, checked by replaying them through the page's own fold code or by a sequence proof.
 * Nothing here reads a notary receipt, a service watermark or a service cursor: order and authority
 * positions come from what the authors signed (`(authorTime, factId)`).
 */
import { domainLabel, factFuelOf, foldEngineOptionsOf, GENESIS_POSITION } from './domain-records.js'
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { computeFactId, decodeKernelCbor, decodeSignedFact, DomainFoldEngine, encodeKernelCbor, encodeSignedFact, encodeUnsignedFactPayload, importedFactOf, verifySignedFact,
  type AuthorityOracle, type SignedFact } from '@chronolog/kernel'
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, ContentAddressedStore, decodeCasNode, MemoryBytesStore, parseCasRef } from '@chronolog/records'
// Each from its own module: the package index brings the process runtimes too
import type { ReducerSandbox } from '@chronolog/materializer'
import { verifyAttestationQuorum, type Attestation } from '@chronolog/materializer/attest-quorum'
import { ATTEST_QUORUM_CAS_REF } from '@chronolog/materializer/attest-quorum-artifact'
import { FuelMeter } from '@chronolog/materializer/fuel'
import { normalizeObservationProjection, observationCoverageRelation, projectObservation, type ObservationProjection } from '@chronolog/materializer/observation-projection'
import { PAGE_REPLAY_CAS_REF } from '@chronolog/materializer/page-replay-artifact'
import {
  normalizePageSequenceProgram, putPageSequenceProof, readPageSequenceJournal, readPageSequenceProof, verifyPageSequenceProof,
  type PageSequenceProgram, type PageSequenceProofBundle,
} from '@chronolog/materializer/page-sequence-proof'
import { replayPageSequence } from '@chronolog/materializer/page-sequence-replay'
import { normalizePageSignatureRows } from '@chronolog/materializer/page-signature-rows'
import { MissingDependencyError } from '@chronolog/materializer/sandbox-errors'
import { SEQUENCE_VERIFIER_CAS_REF } from '@chronolog/materializer/sequence-proof-artifact'
import { AUTHORITY_DOMAIN, authorityPrincipals, genesisLogId, groupAdmits, prepareAuthorityHooks, type BindRegister } from './datalog-authority.js'
import { compareAuthored } from './log-entries.js'
import { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, ModulePrograms, queryTopics } from './log-programs.js'
import { admitsFact, authorityGenesisOf, authorityRecordOf, familyRootOf, genesisRecordOf, genesisRegistersOf, targetMatchesLog } from './log-session-genesis.js'
import { BATCH_INTERPRETER_REF, type RegistrySegment } from './program-registry.js'
import { proofVerifierAt } from './page-observation-registry.js'
import type { DomainLogGenesis, DomainRecord } from './log-session-types.js'
import { pageConsentProjection, PAGE_OUTBOX_TOPIC } from './page-outbox-program.js'

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
/** Facts one certificate covers (authority and observed domain together). */
export const PAGE_OBSERVATION_MAX_FACTS = 8192
/** A packet's nodes, together. */
export const PAGE_OBSERVATION_MAX_PACKET_BYTES = 64 * 1024 * 1024
const MAX_NODE_BYTES = 8 * 1024 * 1024

/** A projection a page replay evaluates: a JSON path into a topic's state, or the topic program's `query`. */
export type PageObservationProjection = Extract<ObservationProjection, { readonly kind: 'json-path' | 'query' }>

/** A page-fact proof's projection: a public program the pinned page guests evaluate over the domain's signed facts. */
export interface PageSequenceProjection { readonly kind: 'page-sequence'; readonly program: PageSequenceProgram }

/** What an export shares: a replayed projection, or a proved page program. */
export type PageExportProjection = PageObservationProjection | PageSequenceProjection

/** A replay certificate: the result of `projection` over the observed domain, folded from exactly `factsRef`'s facts. */
export interface PageReplayCertificate {
  readonly format: 'chronolog-page-observation/v1'
  /** The source log id (`genesisLogId` of the genesis node). */
  readonly source: string
  readonly page: { readonly profile: 'page-replay/v1'; readonly genesisRef: string; readonly domain: string; readonly factsRef: string }
  readonly projection: PageObservationProjection
  readonly coverage: { readonly facts: string; readonly count: number }
  /** The source's signed consent to share this export: a replay certificate of its outbox's consent query. */
  readonly consent?: string
  readonly result: { readonly present: boolean; readonly value: JsonValue }
}

/**
 * A proof certificate: a page-fact sequence proof (`proofs/sequence/page`) that the program's
 * output over the domain's covered signed facts is `result`. The receiver sees fact ids, their
 * count, the program and the output; never the facts.
 */
export interface PageProofCertificate {
  readonly format: 'chronolog-page-observation/v1'
  readonly source: string
  readonly page: { readonly profile: 'page-proof/v1'; readonly genesisRef: string; readonly domain: string }
  readonly proof: {
    readonly profile: 'risc0-page/v1'
    /**
     * The proof verifier the receipts were proved under: the source's `risc0-sequence` registry
     * entry at the coverage (a receiver uses its own copy; packets never carry it). It keeps naming
     * that ref after a rotation, so the certificate keeps verifying with it.
     */
    readonly verifierRef: string
    readonly projection: { readonly receiptRef: string; readonly journalRef: string }
    /** Per batch: its authentication receipt, or disclosed signature rows for its commitment. */
    readonly authentication: readonly ({ readonly receiptRef: string; readonly journalRef: string } | { readonly commitment: string; readonly signaturesRef: string })[]
  }
  readonly projection: PageSequenceProjection
  /** The coverage commitment of the proved fact ids (`chronolog-coverage/v1`) and their count. */
  readonly coverage: { readonly facts: string; readonly count: number }
  readonly consent?: string
  readonly result: { readonly present: true; readonly value: JsonValue }
}

/**
 * A page-sequence replay certificate (docs/VERIFIABLE_SHARING.md, Tier R): the statement a proof
 * certificate makes, with the domain's signed facts instead of receipts. The receiver runs the
 * pinned replay module (`programRef`, its own copy) over them: every signature checked, the program
 * evaluated. Coverage is the domain's fact ids, as a proof's is.
 */
export interface PageSequenceReplayCertificate {
  readonly format: 'chronolog-page-observation/v1'
  readonly source: string
  readonly page: {
    readonly profile: 'page-sequence-replay/v1'; readonly genesisRef: string; readonly domain: string; readonly factsRef: string; readonly programRef: string
    /**
     * The domain's finality certificate (`chronolog-finality-certificate/v2`): when present, the
     * facts are exactly what it accepted, so the result is complete through its cut.
     */
    readonly finality?: string
  }
  readonly projection: PageSequenceProjection
  /** The coverage commitment of the facts (`chronolog-coverage/v1`) and their count. */
  readonly coverage: { readonly facts: string; readonly count: number }
  readonly consent?: string
  readonly result: { readonly present: true; readonly value: JsonValue }
}

/**
 * A member-attested certificate (docs/VERIFIABLE_SHARING.md, Tier A): at least `k` members who may
 * read the domain signed the same statement (`pageAttestationStatement`: program, coverage ids and
 * result), checked by the standard proof verifier `chronolog/attest/quorum` (`verifierRef`, the
 * receiver's own copy). The log declares `k` (its signed consent for the export); who may attest
 * follows from the authority facts the certificate carries, at the finality cut when it names a
 * finality certificate. The receiver never sees a fact of the domain.
 */
export interface PageAttestedCertificate {
  readonly format: 'chronolog-page-observation/v1'
  readonly source: string
  readonly page: {
    readonly profile: 'page-attested/v1'; readonly genesisRef: string; readonly domain: string; readonly verifierRef: string
    /** The authority facts (a `chronolog-page-authority/v1` manifest) the attesters' standing follows from. */
    readonly authorityRef: string
    /** The attested statement's bytes (canonical CBOR). */
    readonly statementRef: string
    /** The attestations: canonical CBOR `[{ key, signature }]`. */
    readonly attestationsRef: string
    readonly finality?: string
  }
  readonly projection: PageSequenceProjection
  readonly coverage: { readonly facts: string; readonly count: number }
  readonly consent: string
  readonly result: { readonly present: true; readonly value: JsonValue }
}

/** Every evidence kind a page shares: replay of its facts (a fold, or a page-sequence program), a proof over them, or members' attestations. */
export type PageObservationCertificate = PageReplayCertificate | PageProofCertificate | PageSequenceReplayCertificate | PageAttestedCertificate

const isFoldReplay = (c: PageObservationCertificate): c is PageReplayCertificate => c.page.profile === 'page-replay/v1'
const isProof = (c: PageObservationCertificate): c is PageProofCertificate => c.page.profile === 'page-proof/v1'
const isAttested = (c: PageObservationCertificate): c is PageAttestedCertificate => c.page.profile === 'page-attested/v1'

/** A content node of a packet (canonical encoded CAS node bytes). */
export interface PageObservationNode { readonly hash: string; readonly bytes: Uint8Array }

/** A certificate and the content nodes needed to verify it. Any transport may carry it; none is trusted. */
export interface PageObservationPacket {
  readonly certificate: PageObservationCertificate
  readonly nodes: readonly PageObservationNode[]
}

/** The consent a certificate carries, as the source's own log states it (checked by replay). */
export interface PageConsent {
  readonly name: string
  /** The export it names (`pageExportDigest` of its domain and projection). */
  readonly export: string
  /** Page log ids the export may go to, or `'*'` (anyone). */
  readonly to: readonly string[] | '*'
  /** When an administrator declared it (author time). */
  readonly at: number
  /** How many members must attest a result of the export (Tier A). TODO(ledger step 2): moves to the verifier's `registry_entry`. */
  readonly quorum?: number
}

/** What a verification established. Without a finality certificate it says nothing about completeness. */
export interface PageObservationVerdict {
  readonly id: string
  readonly source: string
  readonly domain: string
  readonly projection: PageExportProjection
  readonly result: { readonly present: boolean; readonly value: JsonValue }
  /** Covered fact ids, sorted, their count and the coverage commitment. */
  readonly coverage: { readonly ids: readonly string[]; readonly count: number; readonly digest: string }
  readonly evidence: 'replay' | 'page-proof' | 'attested'
  /** The finality certificate that made the coverage complete through `cut` (author time), or `null`. */
  readonly finality: { readonly certificate: string; readonly cut: number } | null
  /** The source's consent for this export, or `null` when the certificate carries none. */
  readonly consent: PageConsent | null
}

function record(raw: unknown, code = 'PAGE_OBSERVATION_INVALID'): Record<string, unknown> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(code)
  return raw as Record<string, unknown>
}
function exactKeys(raw: Record<string, unknown>, keys: readonly string[], code = 'PAGE_OBSERVATION_INVALID'): void {
  if (Object.keys(raw).length !== keys.length || keys.some(k => !Object.hasOwn(raw, k))) throw new Error(code)
}

export function normalizePageProjection(raw: unknown): PageObservationProjection {
  const p = normalizeObservationProjection(raw)
  if (p.kind !== 'json-path' && p.kind !== 'query') throw new Error('PAGE_OBSERVATION_PROJECTION_UNSUPPORTED')
  return p
}

/** An export's projection: replayed (`json-path`, `query`) or proved (`page-sequence`). */
export function normalizeExportProjection(raw: unknown): PageExportProjection {
  const r = record(raw, 'PAGE_OBSERVATION_PROJECTION_UNSUPPORTED')
  if (r.kind !== 'page-sequence') return normalizePageProjection(raw)
  exactKeys(r, ['kind', 'program'], 'PAGE_OBSERVATION_PROJECTION_UNSUPPORTED')
  return { kind: 'page-sequence', program: normalizePageSequenceProgram(r.program) }
}

/** What a source's consent names: the export's domain and projection. */
export function pageExportDigest(domain: string, projection: PageExportProjection): string {
  return bytesToHex(sha256Sync(utf8(canonicalJson({ format: 'chronolog-page-export/v1', domain, projection: normalizeExportProjection(projection) } as unknown as JsonValue))))
}

const isRef = (v: unknown): v is string => typeof v === 'string' && REF.test(v)
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= PAGE_OBSERVATION_MAX_FACTS
const isDomain = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 128

function receiptRefs(raw: unknown): { readonly receiptRef: string; readonly journalRef: string } {
  const r = record(raw)
  exactKeys(r, ['receiptRef', 'journalRef'])
  if (!isRef(r.receiptRef) || !isRef(r.journalRef)) throw new Error('PAGE_OBSERVATION_INVALID')
  return { receiptRef: r.receiptRef, journalRef: r.journalRef }
}

function batchRefs(raw: unknown): { readonly receiptRef: string; readonly journalRef: string } | { readonly commitment: string; readonly signaturesRef: string } {
  const r = record(raw)
  if (!Object.hasOwn(r, 'commitment')) return receiptRefs(r)
  exactKeys(r, ['commitment', 'signaturesRef'])
  if (typeof r.commitment !== 'string' || !HASH.test(r.commitment) || !isRef(r.signaturesRef)) throw new Error('PAGE_OBSERVATION_INVALID')
  return { commitment: r.commitment, signaturesRef: r.signaturesRef }
}

/** The canonical form of a certificate; anything else (extra fields, bad refs, an unknown profile) throws. */
export function normalizePageCertificate(raw: unknown): PageObservationCertificate {
  const c = record(raw)
  const consent = Object.hasOwn(c, 'consent') ? ['consent'] : []
  if (c.format !== 'chronolog-page-observation/v1' || typeof c.source !== 'string' || !HASH.test(c.source)) throw new Error('PAGE_OBSERVATION_INVALID')
  if (consent.length > 0 && !isRef(c.consent)) throw new Error('PAGE_OBSERVATION_INVALID')
  const page = record(c.page), coverage = record(c.coverage), result = record(c.result)
  exactKeys(coverage, ['facts', 'count'])
  exactKeys(result, ['present', 'value'])
  if (!isRef(page.genesisRef) || !isDomain(page.domain) || !isRef(coverage.facts) || !isCount(coverage.count) || typeof result.present !== 'boolean') throw new Error('PAGE_OBSERVATION_INVALID')
  const value = normalizeJsonValue(result.value)
  const tail = consent.length > 0 ? { consent: c.consent as string } : {}
  if (page.profile === 'page-proof/v1') {
    exactKeys(c, ['format', 'source', 'page', 'proof', 'projection', 'coverage', ...consent, 'result'])
    exactKeys(page, ['profile', 'genesisRef', 'domain'])
    const proof = record(c.proof)
    exactKeys(proof, ['profile', 'verifierRef', 'projection', 'authentication'])
    if (proof.profile !== 'risc0-page/v1' || !isRef(proof.verifierRef) || !Array.isArray(proof.authentication) ||
        proof.authentication.length < 1 || proof.authentication.length > 16 || result.present !== true) throw new Error('PAGE_OBSERVATION_INVALID')
    const projection = normalizeExportProjection(c.projection)
    if (projection.kind !== 'page-sequence') throw new Error('PAGE_OBSERVATION_INVALID')
    return {
      format: 'chronolog-page-observation/v1', source: c.source,
      page: { profile: 'page-proof/v1', genesisRef: page.genesisRef, domain: page.domain },
      proof: { profile: 'risc0-page/v1', verifierRef: proof.verifierRef, projection: receiptRefs(proof.projection), authentication: (proof.authentication as unknown[]).map(batchRefs) },
      projection, coverage: { facts: coverage.facts, count: coverage.count }, ...tail, result: { present: true, value },
    }
  }
  exactKeys(c, ['format', 'source', 'page', 'projection', 'coverage', ...consent, 'result'])
  if (page.profile === 'page-attested/v1') {
    const finality = Object.hasOwn(page, 'finality') ? ['finality'] : []
    exactKeys(page, ['profile', 'genesisRef', 'domain', 'verifierRef', 'authorityRef', 'statementRef', 'attestationsRef', ...finality])
    if (page.verifierRef !== ATTEST_QUORUM_CAS_REF || !isRef(page.authorityRef) || !isRef(page.statementRef) || !isRef(page.attestationsRef) ||
        (finality.length > 0 && !isRef(page.finality)) || consent.length === 0 || result.present !== true) throw new Error('PAGE_OBSERVATION_INVALID')
    const projection = normalizeExportProjection(c.projection)
    if (projection.kind !== 'page-sequence') throw new Error('PAGE_OBSERVATION_INVALID')
    return {
      format: 'chronolog-page-observation/v1', source: c.source,
      page: { profile: 'page-attested/v1', genesisRef: page.genesisRef, domain: page.domain, verifierRef: ATTEST_QUORUM_CAS_REF, authorityRef: page.authorityRef,
        statementRef: page.statementRef, attestationsRef: page.attestationsRef, ...(finality.length > 0 ? { finality: page.finality as string } : {}) },
      projection, coverage: { facts: coverage.facts, count: coverage.count }, consent: c.consent as string, result: { present: true, value },
    }
  }
  if (page.profile === 'page-sequence-replay/v1') {
    const finality = Object.hasOwn(page, 'finality') ? ['finality'] : []
    exactKeys(page, ['profile', 'genesisRef', 'domain', 'factsRef', 'programRef', ...finality])
    if (!isRef(page.factsRef) || page.programRef !== PAGE_REPLAY_CAS_REF || result.present !== true || (finality.length > 0 && !isRef(page.finality))) throw new Error('PAGE_OBSERVATION_INVALID')
    const projection = normalizeExportProjection(c.projection)
    if (projection.kind !== 'page-sequence') throw new Error('PAGE_OBSERVATION_INVALID')
    return {
      format: 'chronolog-page-observation/v1', source: c.source,
      page: { profile: 'page-sequence-replay/v1', genesisRef: page.genesisRef, domain: page.domain, factsRef: page.factsRef, programRef: PAGE_REPLAY_CAS_REF,
        ...(finality.length > 0 ? { finality: page.finality as string } : {}) },
      projection, coverage: { facts: coverage.facts, count: coverage.count }, ...tail, result: { present: true, value },
    }
  }
  exactKeys(page, ['profile', 'genesisRef', 'domain', 'factsRef'])
  if (page.profile !== 'page-replay/v1' || !isRef(page.factsRef) || coverage.facts !== page.factsRef) throw new Error('PAGE_OBSERVATION_INVALID')
  if (!result.present && value !== null) throw new Error('PAGE_OBSERVATION_ABSENCE_INVALID')
  return {
    format: 'chronolog-page-observation/v1', source: c.source,
    page: { profile: 'page-replay/v1', genesisRef: page.genesisRef, domain: page.domain, factsRef: page.factsRef },
    projection: normalizePageProjection(c.projection),
    coverage: { facts: page.factsRef, count: coverage.count }, ...tail,
    result: { present: result.present, value },
  }
}

/** Every content node a certificate names (its links); the pinned verifier and replay module are not among them. */
function certificateLinks(c: PageObservationCertificate): string[] {
  const refs = isProof(c)
    ? [c.page.genesisRef, ...[c.proof.projection, ...c.proof.authentication].flatMap(r => 'commitment' in r ? [r.signaturesRef] : [r.receiptRef, r.journalRef])]
    : isAttested(c) ? [c.page.genesisRef, c.page.authorityRef, c.page.statementRef, c.page.attestationsRef]
      : [c.page.genesisRef, c.page.factsRef]
  if ((c.page.profile === 'page-sequence-replay/v1' || c.page.profile === 'page-attested/v1') && c.page.finality !== undefined) refs.push(c.page.finality)
  if (c.consent !== undefined) refs.push(c.consent)
  return [...new Set(refs.map(parseCasRef))].sort()
}

/** A certificate's id: the content hash of its canonical JSON, linking what it names. */
export function pageObservationId(raw: PageObservationCertificate): string {
  const c = normalizePageCertificate(raw)
  return casRef(computeCasHash(utf8(canonicalJson(c as unknown as JsonValue)), certificateLinks(c)))
}

async function putPageCertificate(cas: ContentAddressedStore, raw: PageObservationCertificate): Promise<string> {
  const c = normalizePageCertificate(raw)
  return casRef(await cas.put(utf8(canonicalJson(c as unknown as JsonValue)), certificateLinks(c), 'public'))
}

async function readNode(cas: ContentAddressedStore, hash: string) {
  const node = await cas.get(hash, 'public')
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  if (node.bytes.byteLength > MAX_NODE_BYTES) throw new Error('PAGE_OBSERVATION_NODE_TOO_LARGE')
  return node
}

// ── Fact sets ──

interface FactSetManifest {
  readonly format: 'chronolog-page-facts/v1'
  readonly source: string
  /** Each section's facts by content hash, in authored order. The authority domain comes first. */
  readonly domains: readonly { readonly domain: string; readonly facts: readonly string[] }[]
  /** Content of the observed domain's programs (modules and imports), so the closure replays. */
  readonly programs: readonly string[]
}

/** A domain's facts in authored order, duplicates dropped. */
export function authoredOrder(facts: readonly SignedFact[]): SignedFact[] {
  const rows = new Map<string, { fact: SignedFact; id: string; t: number }>()
  for (const fact of facts) {
    const id = computeFactId(fact)
    if (!rows.has(id)) rows.set(id, { fact, id, t: fact.authorTime ?? 0 })
  }
  return [...rows.values()].sort(compareAuthored).map(r => r.fact)
}

const contentHash = (ref: string): string | null => /^cas:sha256-([0-9a-f]{64})$/u.exec(ref)?.[1] ?? null

/** The module and import content of every binding of `domain` (what replaying it loads). */
function programContent(bindings: Iterable<BindRegister>, domain: string): string[] {
  const out = new Set<string>()
  for (const b of bindings) {
    if (b.domain !== domain) continue
    const migrations = (b.migrations ?? []).flatMap(({ program }) => program.testPkgRef ? [program.pkgRef, program.testPkgRef] : [program.pkgRef])
    for (const ref of [b.module, ...Object.values(b.imports), ...migrations]) {
      const h = contentHash(ref)
      if (h !== null) out.add(h)
    }
  }
  return [...out].sort()
}

// ── Replay ──

function domainSpecOf(genesis: DomainLogGenesis, domain: string): DomainRecord {
  const spec = genesisRecordOf(genesis, domain)
  if (spec === undefined) throw new Error(`PAGE_OBSERVATION_UNKNOWN_DOMAIN:${domain}`)
  return spec
}

function checkFacts(genesis: DomainLogGenesis, spec: DomainRecord, facts: readonly SignedFact[]): void {
  for (const fact of facts) {
    if (fact.label !== domainLabel(spec) || !admitsFact(fact, genesis)) throw new Error('PAGE_OBSERVATION_FACT_OUT_OF_SCOPE')
    if (!verifySignedFact(fact)) throw new Error('PAGE_OBSERVATION_FACT_SIGNATURE')
  }
}

function oracleOf(view: LogAuthorityView, spec: DomainRecord): AuthorityOracle {
  return {
    reservedTopic: (name, position) => view.reservedTopic(name, position),
    can: (principalHex, action, resource, position) => view.can(principalHex, action, resource, position),
    isSealed: (capability, resource, position) => view.isSealed(capability, resource, position),
    grants: position => view.grants(position),
    declaredCapabilities: position => view.declaredCapabilities(position),
    guest: (fact, topic, position, timeMs) => view.guest(fact, topic, position, timeMs),
    account: (principalHex, position) => view.account(principalHex, position),
    // The domain's declared per-fact budget, as the session folds it
    fuelBudget: () => ({ mode: 'metered', max: factFuelOf(spec) }),
  }
}

interface Folded {
  readonly authorityKey: string
  readonly domainIds: readonly string[]
  readonly engine: DomainFoldEngine
  readonly view: LogAuthorityView
  readonly programs: ModulePrograms
}

/** Folded engines of the last few verified fact sets per sandbox, so a follower folds only a new suffix. */
const foldsBySandbox = new WeakMap<ReducerSandbox, Map<string, Folded>>()
const MAX_FOLDS = 8

async function syncBindings(engine: DomainFoldEngine, view: LogAuthorityView, programs: ModulePrograms, domain: string, atMs: number): Promise<void> {
  const bindings = view.bindings(atMs), exact = exactNames(bindings.values())
  for (const b of bindings.values()) {
    if (b.domain !== domain) continue
    if (!needsTrackedBindingSync(engine, b)) continue
    if (bindingDerivations(b) !== null) throw new Error('PAGE_OBSERVATION_UNSUPPORTED:derivations')
    if (b.interpreterRef === BATCH_INTERPRETER_REF) throw new Error('PAGE_OBSERVATION_UNSUPPORTED:batch-program')
    const missing = await programs.missing(b)
    if (missing.length > 0) throw new MissingDependencyError(missing[0]!, 'cas')
    const program = await programs.prepare(b)
    if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
    await syncTrackedBinding(engine, b, programs, exact)
  }
}

/**
 * Fold `domain` of the page log `genesis` from exactly these facts: the authority facts in authored
 * order (each at its author time), then the domain's facts in authored order, each checked against
 * the authority at its author time and run by the programs bound then. One `DomainFoldEngine` and
 * the page's own `ModulePrograms`: the same code a page session folds with.
 */
export async function foldPageDomain(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly authority: readonly SignedFact[]
  readonly facts: readonly SignedFact[]
  readonly cas: ContentAddressedStore
  readonly sandbox: ReducerSandbox
  /** Reuse a fold of an earlier set this one extends (verification only; default true). */
  readonly reuse?: boolean
}): Promise<Folded> {
  const { genesis, domain } = input
  if (domain === AUTHORITY_DOMAIN) throw new Error('PAGE_OBSERVATION_UNSUPPORTED:authority-domain')
  const spec = domainSpecOf(genesis, domain)
  const authority = authoredOrder(input.authority), facts = authoredOrder(input.facts)
  if (authority.length + facts.length > PAGE_OBSERVATION_MAX_FACTS) throw new Error('PAGE_OBSERVATION_TOO_MANY_FACTS')
  checkFacts(genesis, authorityRecordOf(genesis), authority)
  checkFacts(genesis, spec, facts)
  const authorityKey = authority.map(computeFactId).join(','), domainIds = facts.map(computeFactId)
  const key = `${genesis.logId}:${domain}`
  let folds = foldsBySandbox.get(input.sandbox)
  if (folds === undefined) foldsBySandbox.set(input.sandbox, folds = new Map<string, Folded>())
  const cached = input.reuse === false ? undefined : folds.get(key)
  let engine: DomainFoldEngine, view: LogAuthorityView, programs: ModulePrograms, start = 0
  if (cached !== undefined && cached.authorityKey === authorityKey && cached.domainIds.length <= domainIds.length &&
      cached.domainIds.every((id, i) => domainIds[i] === id)) {
    engine = cached.engine.clone()
    view = cached.view
    programs = cached.programs
    start = cached.domainIds.length
  } else {
    view = new LogAuthorityView(genesis)
    await prepareAuthorityHooks({ facts: authority })
    view.ingest(authority)
    programs = new ModulePrograms({ logId: genesis.logId, cas: input.cas, sandbox: input.sandbox })
    engine = new DomainFoldEngine(foldEngineOptionsOf(spec, { logId: genesis.logId, familyRootLogId: familyRootOf(genesis) }))
  }
  const oracle = oracleOf(view, spec)
  for (const fact of facts.slice(start)) {
    // A withdrawn fact never happened: the covered set's latest withdrawals apply wherever it stands
    if (view.withdrawn(domain, computeFactId(fact))) continue
    const at = fact.authorTime ?? 0
    await syncBindings(engine, view, programs, domain, at)
    await engine.fold([{ fact, authorityPosition: at, authority: oracle, timeMs: at }])
  }
  await syncBindings(engine, view, programs, domain, Number.MAX_SAFE_INTEGER)
  const folded = { authorityKey, domainIds, engine, view, programs }
  if (input.reuse !== false) {
    folds.delete(key)
    folds.set(key, { ...folded, engine: engine.clone() })
    while (folds.size > MAX_FOLDS) folds.delete(folds.keys().next().value!)
  }
  return folded
}

/** Evaluate a projection on a folded domain: missing and JSON null are different statements. */
export async function projectFolded(folded: Folded, projection: PageObservationProjection): Promise<{ readonly present: boolean; readonly value: JsonValue }> {
  const p = normalizePageProjection(projection)
  const { engine, view } = folded
  if (!engine.hasTopic(p.topic)) return { present: false, value: null }
  if (p.kind === 'json-path') {
    const state = engine.getTopicState(p.topic)
    if (state === undefined) return { present: false, value: null }
    return projectObservation({ [p.topic]: normalizeJsonValue(structuredClone(state)) }, p)
  }
  const hash = engine.getBinding(p.topic)
  const program = hash === undefined ? undefined : folded.programs.get(hash, engine.domain)
  if (program === undefined || isBatch(program)) throw new Error(`PAGE_OBSERVATION_TOPIC_NOT_QUERYABLE:${p.topic}`)
  const states = engine.topicStates(true)
  const value = await program.query(states.get(p.topic), p.input, {
    topic: p.topic, topics: queryTopics(states), topicPrograms: engine.topicPrograms(), label: engine.label,
    authorityGrants: view.grants(Number.MAX_SAFE_INTEGER), declaredCapabilities: view.declaredCapabilities(Number.MAX_SAFE_INTEGER), foldHeads: engine.foldHeads(), results: engine.getTopicResults(p.topic),
  })
  return { present: true, value: normalizeJsonValue(value ?? null) }
}

// ── Producing ──

/** The domain's facts a page-fact proof covers: what `heldFacts` returns, deduplicated, in authored order. */
function sequenceFacts(genesis: DomainLogGenesis, domain: string, facts: readonly SignedFact[], max: number): { readonly label: string; readonly facts: SignedFact[] } {
  if (domain === AUTHORITY_DOMAIN) throw new Error('PAGE_OBSERVATION_UNSUPPORTED:authority-domain')
  const spec = domainSpecOf(genesis, domain)
  const ordered = authoredOrder(facts)
  checkFacts(genesis, spec, ordered)
  // The page core takes this log's own facts, its family's written here and imports (judged by the
  // genesis node it is given), never a lineage target
  if (ordered.some(f => f.target.kind === 'lineage')) throw new Error('PAGE_OBSERVATION_UNSUPPORTED:fact-target')
  if (ordered.length === 0) throw new Error('PAGE_OBSERVATION_PROOF_EMPTY')
  // A run is bounded by its signature checks: an import is two (its own and its command's)
  if (ordered.length + ordered.filter(f => importedFactOf(f) !== null).length > max) throw new Error(max === PAGE_PROOF_MAX_FACTS ? 'PAGE_OBSERVATION_PROOF_TOO_MANY_FACTS' : 'PAGE_OBSERVATION_TOO_MANY_FACTS')
  return { label: domainLabel(spec), facts: ordered }
}

/** Facts one page-fact proof covers (the pinned guest's limit). */
export const PAGE_PROOF_MAX_FACTS = 256

/** The witnesses a page-fact proof is proven from (`tools/prove-page-observation.mjs`): private, never shared. */
export interface PageProofWitnesses {
  readonly source: string
  readonly domain: string
  readonly label: string
  readonly program: PageSequenceProgram
  /** The authentication guest's input (`chronolog_sequence_page_core::PageWitness`, JSON). */
  readonly authenticate: unknown
  /** The projection guest's input: the same facts and salt, and the program. */
  readonly project: unknown
}

/**
 * The witnesses for proving `program` over the given facts of `domain` (every fact the prover
 * holds, decrypted): each fact's signed payload and signature, one batch under a fresh salt. They
 * hold the facts themselves: keep them on the proving device.
 */
export function pageProofWitnesses(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly program: PageSequenceProgram
  readonly facts: readonly SignedFact[]
  /** 32 bytes (default: random). */
  readonly salt?: Uint8Array
  /** A snapshot program's commitment salt, 32 bytes (default: random); none for other outputs. */
  readonly snapshotSalt?: Uint8Array
}): PageProofWitnesses {
  const program = normalizePageSequenceProgram(input.program)
  const { label, facts } = sequenceFacts(input.genesis, input.domain, input.facts, PAGE_PROOF_MAX_FACTS)
  if (facts.length === 0) throw new Error('PAGE_OBSERVATION_PROOF_EMPTY')
  const salt = input.salt ?? globalThis.crypto.getRandomValues(new Uint8Array(32))
  if (salt.length !== 32) throw new Error('PAGE_OBSERVATION_PROOF_SALT_INVALID')
  const batch = { salt: [...salt], facts: facts.map(f => ({ payload: [...encodeUnsignedFactPayload(f)], signature: [...f.signature] })) }
  const base = { source: input.genesis.logId, label, batches: [batch], snapshot_salt: [] as number[], genesis: [...encodeKernelCbor(input.genesis)] }
  let snapshotSalt: number[] = []
  if (program.output.kind === 'snapshot') {
    const salted = input.snapshotSalt ?? globalThis.crypto.getRandomValues(new Uint8Array(32))
    if (salted.length !== 32) throw new Error('PAGE_OBSERVATION_PROOF_SALT_INVALID')
    snapshotSalt = [...salted]
  }
  return {
    source: input.genesis.logId, domain: input.domain, label, program,
    authenticate: { mode: 'authenticate', ...base, program: '' },
    project: { mode: 'project', ...base, program: JSON.stringify(program), snapshot_salt: snapshotSalt },
  }
}

async function addPacket(cas: ContentAddressedStore, packet: PageObservationPacket | undefined): Promise<string | undefined> {
  if (packet === undefined) return undefined
  await loadPacket(packet, cas)
  return putPageCertificate(cas, packet.certificate)
}

async function packetOf(cas: ContentAddressedStore, certificate: PageObservationCertificate): Promise<PageObservationPacket> {
  const root = parseCasRef(await putPageCertificate(cas, certificate))
  const nodes = await cas.collectSubgraph([root], { allowedPartition: 'public', maxNodes: PAGE_OBSERVATION_MAX_FACTS * 4 + 8192, maxBytes: PAGE_OBSERVATION_MAX_PACKET_BYTES })
  return { certificate, nodes: nodes.map(n => ({ hash: n.hash, bytes: n.bytes })) }
}

/**
 * Prepare a replay certificate over the given facts, in a fresh content store: the genesis node, one
 * node per fact, the fact-set manifest and the observed domain's program content. Returns the packet
 * (certificate and every node it needs). Programs are read from `programCas`. `consent` is the
 * packet of the source's consent replay for this export (`pageConsentProjection`).
 */
export async function createPageObservation(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly projection: PageObservationProjection
  readonly authority: readonly SignedFact[]
  readonly facts: readonly SignedFact[]
  readonly programCas: ContentAddressedStore
  readonly sandbox: ReducerSandbox
  readonly consent?: PageObservationPacket
}): Promise<PageObservationPacket> {
  const projection = normalizePageProjection(input.projection)
  const folded = await foldPageDomain({ ...input, cas: input.programCas, reuse: false })
  const result = await projectFolded(folded, projection)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesisHash = await cas.put(encodeKernelCbor(input.genesis), [], 'public')
  const section = async (domain: string, facts: readonly SignedFact[]) => ({ domain, facts: await Promise.all(authoredOrder(facts).map(f => cas.put(encodeSignedFact(f), [], 'public'))) })
  const programs = programContent(folded.view.bindings(Number.MAX_SAFE_INTEGER).values(), input.domain)
  for (const h of programs) await copyClosure(input.programCas, cas, h)
  const manifest: FactSetManifest = {
    format: 'chronolog-page-facts/v1', source: input.genesis.logId,
    domains: [await section(AUTHORITY_DOMAIN, input.authority), await section(input.domain, input.facts)],
    programs,
  }
  const count = manifest.domains.reduce((n, d) => n + d.facts.length, 0)
  const links = [...new Set([...manifest.domains.flatMap(d => d.facts), ...programs])].sort()
  const factsHash = await cas.put(utf8(canonicalJson(manifest as unknown as JsonValue)), links, 'public')
  const consent = await addPacket(cas, input.consent)
  return packetOf(cas, normalizePageCertificate({
    format: 'chronolog-page-observation/v1', source: input.genesis.logId,
    page: { profile: 'page-replay/v1', genesisRef: casRef(genesisHash), domain: input.domain, factsRef: casRef(factsHash) },
    projection, coverage: { facts: casRef(factsHash), count }, ...(consent === undefined ? {} : { consent }), result,
  }))
}

interface SequenceFactsManifest {
  readonly format: 'chronolog-page-sequence-facts/v1'
  readonly source: string
  readonly domain: string
  /** The domain's facts by content hash, in authored order. */
  readonly facts: readonly string[]
}

/**
 * A page-sequence replay certificate over the given facts of `domain` (every fact the device holds,
 * decrypted), evaluated here with the pinned replay module. The packet holds the genesis and the
 * facts: over a private domain it discloses them to whoever gets it.
 */
export async function createPageSequenceReplayObservation(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly program: PageSequenceProgram
  readonly facts: readonly SignedFact[]
  readonly consent?: PageObservationPacket
  /** The domain's finality certificate (its ref, in `cas`): `facts` must be exactly what it accepted. */
  readonly finality?: { readonly certificate: string; readonly cas: ContentAddressedStore }
}): Promise<PageObservationPacket> {
  const program = normalizePageSequenceProgram(input.program)
  const { label, facts } = sequenceFacts(input.genesis, input.domain, input.facts, PAGE_OBSERVATION_MAX_FACTS)
  const statement = await replayPageSequence({ source: input.genesis.logId, label, program, genesis: encodeKernelCbor(input.genesis),
    facts: facts.map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })) })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesisHash = await cas.put(encodeKernelCbor(input.genesis), [], 'public')
  const hashes = await Promise.all(facts.map(f => cas.put(encodeSignedFact(f), [], 'public')))
  const manifest: SequenceFactsManifest = { format: 'chronolog-page-sequence-facts/v1', source: input.genesis.logId, domain: input.domain, facts: hashes }
  const factsHash = await cas.put(utf8(canonicalJson(manifest as unknown as JsonValue)), [...new Set(hashes)].sort(), 'public')
  const consent = await addPacket(cas, input.consent)
  if (input.finality !== undefined) await copyClosure(input.finality.cas, cas, parseCasRef(input.finality.certificate))
  return packetOf(cas, normalizePageCertificate({
    format: 'chronolog-page-observation/v1', source: input.genesis.logId,
    page: { profile: 'page-sequence-replay/v1', genesisRef: casRef(genesisHash), domain: input.domain, factsRef: casRef(factsHash), programRef: PAGE_REPLAY_CAS_REF,
      ...(input.finality === undefined ? {} : { finality: input.finality.certificate }) },
    projection: { kind: 'page-sequence', program },
    coverage: { facts: coverageDigest(statement.coverage), count: statement.coverage.length },
    ...(consent === undefined ? {} : { consent }),
    result: { present: true, value: normalizeJsonValue(statement.output) },
  }))
}

/**
 * A proof certificate from an owner-run proving job's receipts (`bundle`): its statement must be
 * `program` over `domain` of this genesis. The packet holds the genesis and the receipts and
 * journals, never a witness or a fact. Verify it (`verifyPageObservation`) before sharing it.
 */
export async function createPageProofObservation(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly program: PageSequenceProgram
  readonly bundle: PageSequenceProofBundle
  readonly consent?: PageObservationPacket
  /** The proof verifier the receipts were proved under (default: the source's `risc0-sequence` entry at its genesis). */
  readonly verifierRef?: string
}): Promise<PageObservationPacket> {
  const program = normalizePageSequenceProgram(input.program)
  const verifierRef = input.verifierRef ?? proofVerifierAt(genesisRegistersOf(input.genesis), GENESIS_POSITION).ref
  const spec = domainSpecOf(input.genesis, input.domain)
  const statement = readPageSequenceJournal(input.bundle.projection.journal)
  if (statement.source !== input.genesis.logId) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  if (statement.label !== domainLabel(spec) || canonicalJson(statement.program as unknown as JsonValue) !== canonicalJson(program as unknown as JsonValue)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesisHash = await cas.put(encodeKernelCbor(input.genesis), [], 'public')
  const refs = await putPageSequenceProof(cas, input.bundle)
  const consent = await addPacket(cas, input.consent)
  return packetOf(cas, normalizePageCertificate({
    format: 'chronolog-page-observation/v1', source: input.genesis.logId,
    page: { profile: 'page-proof/v1', genesisRef: casRef(genesisHash), domain: input.domain },
    proof: { profile: 'risc0-page/v1', verifierRef, ...refs },
    projection: { kind: 'page-sequence', program },
    coverage: { facts: coverageDigest(statement.coverage), count: statement.coverage.length },
    ...(consent === undefined ? {} : { consent }),
    result: { present: true, value: normalizeJsonValue(statement.output) },
  }))
}

/** A proof bundle as `tools/prove-page-observation.mjs` writes it (JSON, base64 receipts and journals). */
export function decodePageProofBundle(raw: unknown): PageSequenceProofBundle {
  const r = record(typeof raw === 'string' ? JSON.parse(raw) as unknown : raw, 'PAGE_OBSERVATION_BUNDLE_INVALID')
  exactKeys(r, ['format', 'projection', 'authentication'], 'PAGE_OBSERVATION_BUNDLE_INVALID')
  const pair = (x: unknown) => {
    const p = record(x, 'PAGE_OBSERVATION_BUNDLE_INVALID')
    exactKeys(p, ['receipt', 'journal'], 'PAGE_OBSERVATION_BUNDLE_INVALID')
    if (typeof p.receipt !== 'string' || typeof p.journal !== 'string') throw new Error('PAGE_OBSERVATION_BUNDLE_INVALID')
    return { receipt: base64ToBytes(p.receipt), journal: base64ToBytes(p.journal) }
  }
  // A batch may instead carry disclosed signature rows for its commitment (`page-signature-rows.ts`)
  const batch = (x: unknown) => {
    const d = record(x, 'PAGE_OBSERVATION_BUNDLE_INVALID')
    if (!Object.hasOwn(d, 'commitment')) return pair(d)
    exactKeys(d, ['commitment', 'signatures'], 'PAGE_OBSERVATION_BUNDLE_INVALID')
    if (typeof d.commitment !== 'string' || !HASH.test(d.commitment)) throw new Error('PAGE_OBSERVATION_BUNDLE_INVALID')
    return { commitment: d.commitment, signatures: normalizePageSignatureRows(d.signatures) }
  }
  if (r.format !== 'chronolog-page-proof-bundle/v1' || !Array.isArray(r.authentication) || r.authentication.length < 1 || r.authentication.length > 16) throw new Error('PAGE_OBSERVATION_BUNDLE_INVALID')
  return { projection: pair(r.projection), authentication: (r.authentication as unknown[]).map(batch) }
}

async function copyClosure(from: ContentAddressedStore, to: ContentAddressedStore, root: string): Promise<void> {
  const nodes = await from.collectSubgraph([root], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: PAGE_OBSERVATION_MAX_PACKET_BYTES })
  if (!nodes.some(n => n.hash === root)) throw new MissingDependencyError(root, 'cas')
  await to.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
}

// ── Verifying ──

async function readManifest(cas: ContentAddressedStore, c: PageReplayCertificate) {
  const node = await readNode(cas, parseCasRef(c.page.factsRef))
  const m = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)), 'PAGE_OBSERVATION_FACTS_INVALID')
  exactKeys(m, ['format', 'source', 'domains', 'programs'], 'PAGE_OBSERVATION_FACTS_INVALID')
  if (m.format !== 'chronolog-page-facts/v1' || m.source !== c.source || !Array.isArray(m.domains) || m.domains.length !== 2 ||
      !Array.isArray(m.programs) || m.programs.some(h => typeof h !== 'string' || !HASH.test(h))) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const sections = (m.domains as unknown[]).map(raw => {
    const s = record(raw, 'PAGE_OBSERVATION_FACTS_INVALID')
    exactKeys(s, ['domain', 'facts'], 'PAGE_OBSERVATION_FACTS_INVALID')
    if (typeof s.domain !== 'string' || !Array.isArray(s.facts) || s.facts.some(h => typeof h !== 'string' || !HASH.test(h))) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
    return { domain: s.domain, facts: s.facts as string[] }
  })
  if (sections[0]!.domain !== AUTHORITY_DOMAIN || sections[1]!.domain !== c.page.domain) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const links = [...new Set([...sections.flatMap(s => s.facts), ...(m.programs as string[])])].sort()
  if (canonicalJson(links) !== canonicalJson([...node.links])) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const read = async (hashes: readonly string[]) => {
    const out: SignedFact[] = []
    for (const h of hashes) out.push(decodeSignedFact((await readNode(cas, h)).bytes))
    // The listed order must be the authored order: one canonical fact set per set of facts
    const ordered = authoredOrder(out)
    if (ordered.length !== out.length || ordered.some((f, i) => f !== out[i])) throw new Error('PAGE_OBSERVATION_FACTS_NOT_CANONICAL')
    return out
  }
  return { authority: await read(sections[0]!.facts), facts: await read(sections[1]!.facts), programs: m.programs as string[] }
}

async function readSequenceFacts(cas: ContentAddressedStore, c: PageSequenceReplayCertificate): Promise<SignedFact[]> {
  const node = await readNode(cas, parseCasRef(c.page.factsRef))
  const m = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)), 'PAGE_OBSERVATION_FACTS_INVALID')
  exactKeys(m, ['format', 'source', 'domain', 'facts'], 'PAGE_OBSERVATION_FACTS_INVALID')
  if (m.format !== 'chronolog-page-sequence-facts/v1' || m.source !== c.source || m.domain !== c.page.domain || !Array.isArray(m.facts) ||
      m.facts.length > PAGE_OBSERVATION_MAX_FACTS || m.facts.some(h => typeof h !== 'string' || !HASH.test(h))) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const hashes = m.facts as string[]
  if (canonicalJson([...new Set(hashes)].sort()) !== canonicalJson([...node.links])) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const out: SignedFact[] = []
  for (const h of hashes) out.push(decodeSignedFact((await readNode(cas, h)).bytes))
  const ordered = authoredOrder(out)
  if (ordered.length !== out.length || ordered.some((f, i) => f !== out[i])) throw new Error('PAGE_OBSERVATION_FACTS_NOT_CANONICAL')
  return out
}

const isList = (value: unknown): boolean => Array.isArray(value)

async function loadPacket(packet: PageObservationPacket, cas: ContentAddressedStore): Promise<void> {
  if (!isList(packet.nodes) || packet.nodes.length > PAGE_OBSERVATION_MAX_FACTS * 4 + 8192) throw new Error('PAGE_OBSERVATION_PACKET_INVALID')
  if (packet.nodes.reduce((n, node) => n + node.bytes.byteLength, 0) > PAGE_OBSERVATION_MAX_PACKET_BYTES) throw new Error('PAGE_OBSERVATION_PACKET_TOO_LARGE')
  // Every node is checked against its hash as it is stored: a wrong byte is a different node
  await cas.putManyVerified(packet.nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
}

let defaultSandbox: Promise<ReducerSandbox> | null = null
async function sandboxFor(sandbox: ReducerSandbox | undefined): Promise<ReducerSandbox> {
  if (sandbox !== undefined) return sandbox
  defaultSandbox ??= (async () => {
    const [{ QuickJsSandbox }, { createBuiltinRuntime, sqliteProvider }] = await Promise.all([import('@chronolog/materializer/quickjs-sandbox'), import('./builtin-providers.js')])
    return new QuickJsSandbox({ builtins: createBuiltinRuntime({ providers: [sqliteProvider()] }) })
  })()
  return defaultSandbox
}

export interface VerifyPageObservationOptions {
  /** Where the packet's nodes go (default: a fresh in-memory store, so nothing else is read). */
  readonly cas?: ContentAddressedStore
  /** The sandbox replay runs programs in (default: a QuickJS sandbox with SQLite). */
  readonly sandbox?: ReducerSandbox
  /** The proof verifier's bytes, for proof certificates (checked against the resolved registry entry's ref). */
  readonly verifierWasm?: Uint8Array
  /**
   * The source's `risc0-sequence` entry for a proof certificate's coverage (its fact ids, from the
   * unverified journal). Default: the entry the source's genesis seeds, all an outsider can know; a
   * page that holds the source's authority resolves it at the coverage's position.
   */
  readonly resolveVerifier?: (coverage: readonly string[]) => Omit<RegistrySegment, 'from'>
  /** Precompiled verifier modules (static Workers). */
  readonly verifierModules?: Readonly<Record<string, WebAssembly.Module>>
  /** The pinned page-sequence replay module's bytes (checked against `PAGE_REPLAY_CAS_REF`; default: the embedded copy). */
  readonly replayWasm?: Uint8Array
  /** The replay module precompiled (static Workers). */
  readonly replayModule?: WebAssembly.Module
  /** The pinned attestation-quorum verifier's bytes (checked against `ATTEST_QUORUM_CAS_REF`; default: the embedded copy). */
  readonly attestWasm?: Uint8Array
  /** Reject unless the certificate's source is this log id. */
  readonly source?: string
  /** Reject unless the source consented to share this export with this page log (`PAGE_OBSERVATION_NOT_CONSENTED`). */
  readonly recipient?: string
}

async function readGenesis(cas: ContentAddressedStore, c: PageObservationCertificate): Promise<DomainLogGenesis> {
  const node = await readNode(cas, parseCasRef(c.page.genesisRef))
  if (node.links.length !== 0) throw new Error('PAGE_OBSERVATION_GENESIS_INVALID')
  const genesis = decodeKernelCbor(node.bytes) as DomainLogGenesis
  if (genesis === null || typeof genesis !== 'object' || genesisLogId(genesis as unknown as Record<string, unknown>) !== c.source || genesis.logId !== c.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  return genesis
}

/** The consent a certificate links: a replay of the source's outbox consent query for an export of this domain and projection. */
async function verifyConsent(cas: ContentAddressedStore, c: PageObservationCertificate, sandbox: ReducerSandbox): Promise<PageConsent | null> {
  if (c.consent === undefined) return null
  const node = await readNode(cas, parseCasRef(c.consent))
  const nested = normalizePageCertificate(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)))
  if (pageObservationId(nested) !== c.consent || !isFoldReplay(nested) || nested.consent !== undefined || nested.source !== c.source ||
      nested.projection.kind !== 'query' || nested.projection.topic !== PAGE_OUTBOX_TOPIC) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  const input = record(nested.projection.input, 'PAGE_OBSERVATION_CONSENT_INVALID')
  if (typeof input.consent !== 'string' || canonicalJson(nested.projection as unknown as JsonValue) !== canonicalJson(pageConsentProjection(input.consent))) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  const verdict = await verifyPageObservation({ certificate: nested, nodes: [] }, { cas, sandbox })
  if (!verdict.result.present || verdict.result.value === null) throw new Error('PAGE_OBSERVATION_CONSENT_WITHDRAWN')
  const v = record(verdict.result.value, 'PAGE_OBSERVATION_CONSENT_INVALID')
  if (v.name !== input.consent || v.export !== pageExportDigest(c.page.domain, c.projection) || typeof v.at !== 'number') throw new Error('PAGE_OBSERVATION_CONSENT_MISMATCH')
  const to = v.to === '*' ? '*' : Array.isArray(v.to) && v.to.every(t => typeof t === 'string' && HASH.test(t)) ? v.to as string[] : null
  if (to === null) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  if (v.quorum !== undefined && (typeof v.quorum !== 'number' || !Number.isSafeInteger(v.quorum) || v.quorum < 1)) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  return { name: input.consent, export: v.export, to, at: v.at, ...(v.quorum === undefined ? {} : { quorum: v.quorum }) }
}

/**
 * Complete through a finality certificate's cut: `ids` must be exactly the facts it accepted. With
 * `authority`, those facts must be exactly what its authority certificate accepted (the attesters'
 * standing follows from them, so none may be left out).
 */
async function checkFinality(cas: ContentAddressedStore, genesisRef: string, domain: string, ref: string, ids: readonly string[], authority: readonly SignedFact[] | null): Promise<{ readonly certificate: string; readonly cut: number }> {
  const { readFinalityCertificate, verifyFinalityCertificate } = await import('./finality-certificate.js')
  const f = await readFinalityCertificate(cas, ref)
  if (f.genesis !== genesisRef || f.domain !== domain || f.cut.lane !== 'authored-order' || f.authority === null) throw new Error('PAGE_OBSERVATION_FINALITY_MISMATCH')
  const decided = await verifyFinalityCertificate(f, cas)
  const same = (a: readonly string[], b: readonly string[]) => { const set = new Set(b); return a.length === set.size && a.every(id => set.has(id)) }
  if (!same(decided.decided.accepted, ids)) throw new Error('PAGE_OBSERVATION_INCOMPLETE')
  if (authority !== null && !same((await verifyFinalityCertificate(await readFinalityCertificate(cas, f.authority), cas)).decided.accepted, authority.map(computeFactId))) throw new Error('PAGE_OBSERVATION_AUTHORITY_INCOMPLETE')
  return { certificate: ref, cut: f.cut.finalThroughMs }
}

/**
 * Who holds `cap` on `domain` at `at` (author time), as device keys (hex, sorted), and the unbounded
 * subjects that hold it, which no one enumerates: the attestation-quorum verifier's eligible set is
 * `principals`. The shape of the ledger's `holders(state, cap, 'domain:<d>', at)`.
 * TODO(ledger step 5): call `holders` of @chronolog/authority (feat/ledger-cr1-cr8, evaluator.ts)
 * here, with `observe.attest` or `read` as the log grants it; until then `read` is `read` on the log
 * plus the domain's key group, and a public domain's readers are `@anyone`.
 */
export function holdersAt(view: LogAuthorityView, genesis: DomainLogGenesis, cap: 'read', domain: string, at: number): { readonly principals: readonly string[]; readonly unbounded: readonly string[] } {
  const label = domainLabel(domainSpecOf(genesis, domain))
  const regs = view.atTime(at).registers
  const principals = [...authorityPrincipals(regs)].sort()
    .filter(p => view.can(p, cap, genesis.logId, at) && (label === 'public' || groupAdmits(authorityGenesisOf(genesis), regs, label, p)))
  return { principals, unbounded: label === 'public' ? ['@anyone'] : [] }
}

/**
 * The device keys (hex, sorted) that may attest a statement of `domain` at `at`: `holdersAt` over
 * the authority facts a certificate carries (`authority`, in the authored order it lists them). The
 * verifier's caller and whoever assembles a certificate (`share(name, { evidence: 'attested' })`)
 * both ask this, so an assembled set holds no signer the verifier would refuse (it refuses the
 * whole set for one: `ineligible_signer`).
 */
export function attestersAt(genesis: DomainLogGenesis, authority: readonly SignedFact[], domain: string, at: number): readonly string[] {
  const view = new LogAuthorityView(genesis)
  view.ingest(authority)
  return holdersAt(view, genesis, 'read', domain, at).principals
}

/** What members attest: the export's program over exactly these fact ids of the domain, and its result. */
export interface PageAttestationStatement {
  readonly format: 'chronolog-page-attestation/v1'
  readonly source: string
  readonly domain: string
  readonly projection: PageSequenceProjection
  /** The covered fact ids, sorted. */
  readonly coverage: readonly string[]
  /** The finality certificate the coverage is complete through, or `null`. */
  readonly finality: string | null
  readonly result: JsonValue
}

/** The statement's canonical bytes (what an attester signs, behind `ATTEST_DOMAIN`). */
export function pageAttestationStatement(s: Omit<PageAttestationStatement, 'format'>): Uint8Array {
  const coverage = [...new Set(s.coverage)].sort()
  if (coverage.length !== s.coverage.length || coverage.some(id => !HASH.test(id))) throw new Error('PAGE_OBSERVATION_STATEMENT_INVALID')
  return encodeKernelCbor({ format: 'chronolog-page-attestation/v1', source: s.source, domain: s.domain, projection: normalizeExportProjection(s.projection),
    coverage, finality: s.finality, result: normalizeJsonValue(s.result) })
}

function readAttestationStatement(bytes: Uint8Array): PageAttestationStatement {
  const r = record(decodeKernelCbor(bytes), 'PAGE_OBSERVATION_STATEMENT_INVALID')
  exactKeys(r, ['format', 'source', 'domain', 'projection', 'coverage', 'finality', 'result'], 'PAGE_OBSERVATION_STATEMENT_INVALID')
  if (r.format !== 'chronolog-page-attestation/v1' || typeof r.source !== 'string' || typeof r.domain !== 'string' || !Array.isArray(r.coverage) ||
      (r.finality !== null && !isRef(r.finality))) throw new Error('PAGE_OBSERVATION_STATEMENT_INVALID')
  const projection = normalizeExportProjection(r.projection)
  if (projection.kind !== 'page-sequence') throw new Error('PAGE_OBSERVATION_STATEMENT_INVALID')
  const s = { source: r.source, domain: r.domain, projection, coverage: r.coverage as string[], finality: r.finality, result: r.result as JsonValue }
  // One encoding per statement
  const again = pageAttestationStatement(s)
  if (again.length !== bytes.length || again.some((b, i) => b !== bytes[i])) throw new Error('PAGE_OBSERVATION_STATEMENT_INVALID')
  return { format: 'chronolog-page-attestation/v1', ...s }
}

/**
 * The statement a member attests for `program` over the facts it holds of `domain` (decrypted): the
 * replay module evaluates it, so every member that holds the same facts states the same bytes.
 */
export async function attestPageSequence(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly program: PageSequenceProgram
  readonly facts: readonly SignedFact[]
  readonly finality?: string
}): Promise<Uint8Array> {
  const program = normalizePageSequenceProgram(input.program)
  const { label, facts } = sequenceFacts(input.genesis, input.domain, input.facts, PAGE_OBSERVATION_MAX_FACTS)
  const replayed = await replayPageSequence({ source: input.genesis.logId, label, program, genesis: encodeKernelCbor(input.genesis),
    facts: facts.map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })) })
  return pageAttestationStatement({ source: input.genesis.logId, domain: input.domain, projection: { kind: 'page-sequence', program },
    coverage: replayed.coverage, finality: input.finality ?? null, result: normalizeJsonValue(replayed.output) })
}

async function readAuthorityManifest(cas: ContentAddressedStore, c: PageAttestedCertificate, genesis: DomainLogGenesis): Promise<SignedFact[]> {
  const node = await readNode(cas, parseCasRef(c.page.authorityRef))
  const m = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)), 'PAGE_OBSERVATION_FACTS_INVALID')
  exactKeys(m, ['format', 'source', 'facts'], 'PAGE_OBSERVATION_FACTS_INVALID')
  if (m.format !== 'chronolog-page-authority/v1' || m.source !== c.source || !Array.isArray(m.facts) || m.facts.length > PAGE_OBSERVATION_MAX_FACTS ||
      m.facts.some(h => typeof h !== 'string' || !HASH.test(h))) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  if (canonicalJson([...new Set(m.facts as string[])].sort()) !== canonicalJson([...node.links])) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const out: SignedFact[] = []
  for (const h of m.facts as string[]) {
    const fact = decodeSignedFact((await readNode(cas, h)).bytes)
    if (!targetMatchesLog(fact.target, genesis) || fact.label !== domainLabel(authorityRecordOf(genesis)) || !verifySignedFact(fact)) throw new Error('PAGE_OBSERVATION_FACT_SIGNATURE')
    out.push(fact)
  }
  return out
}

async function readAttestations(cas: ContentAddressedStore, c: PageAttestedCertificate): Promise<Attestation[]> {
  const raw = decodeKernelCbor((await readNode(cas, parseCasRef(c.page.attestationsRef))).bytes)
  if (!Array.isArray(raw) || raw.length > 256) throw new Error('PAGE_OBSERVATION_ATTESTATIONS_INVALID')
  return raw.map(a => {
    const r = record(a, 'PAGE_OBSERVATION_ATTESTATIONS_INVALID')
    exactKeys(r, ['key', 'signature'], 'PAGE_OBSERVATION_ATTESTATIONS_INVALID')
    if (!(r.key instanceof Uint8Array) || !(r.signature instanceof Uint8Array)) throw new Error('PAGE_OBSERVATION_ATTESTATIONS_INVALID')
    return { key: r.key, signature: r.signature }
  })
}

/**
 * A member-attested certificate from a statement (`attestPageSequence`) and members' attestations of
 * it. `consent` (required) is the replay of the export's consent, which declares the quorum; the
 * authority facts are every authority fact the sharer holds (with `finality`, exactly what its
 * authority certificate accepted).
 */
export async function createPageAttestedObservation(input: {
  readonly genesis: DomainLogGenesis
  readonly statement: Uint8Array
  readonly attestations: readonly Attestation[]
  readonly authority: readonly SignedFact[]
  readonly consent: PageObservationPacket
  readonly finality?: { readonly certificate: string; readonly cas: ContentAddressedStore }
}): Promise<PageObservationPacket> {
  const s = readAttestationStatement(input.statement)
  if (s.source !== input.genesis.logId || s.finality !== (input.finality?.certificate ?? null)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesisHash = await cas.put(encodeKernelCbor(input.genesis), [], 'public')
  const hashes = await Promise.all(authoredOrder(input.authority).map(f => cas.put(encodeSignedFact(f), [], 'public')))
  const authorityHash = await cas.put(utf8(canonicalJson({ format: 'chronolog-page-authority/v1', source: input.genesis.logId, facts: hashes })), [...new Set(hashes)].sort(), 'public')
  const statementHash = await cas.put(input.statement, [], 'public')
  const attestationsHash = await cas.put(encodeKernelCbor(input.attestations.map(a => ({ key: a.key, signature: a.signature }))), [], 'public')
  const consent = await addPacket(cas, input.consent)
  if (input.finality !== undefined) await copyClosure(input.finality.cas, cas, parseCasRef(input.finality.certificate))
  return packetOf(cas, normalizePageCertificate({
    format: 'chronolog-page-observation/v1', source: input.genesis.logId,
    page: { profile: 'page-attested/v1', genesisRef: casRef(genesisHash), domain: s.domain, verifierRef: ATTEST_QUORUM_CAS_REF, authorityRef: casRef(authorityHash),
      statementRef: casRef(statementHash), attestationsRef: casRef(attestationsHash), ...(input.finality === undefined ? {} : { finality: input.finality.certificate }) },
    projection: s.projection, coverage: { facts: coverageDigest(s.coverage), count: s.coverage.length }, consent: consent!, result: { present: true, value: s.result },
  }))
}

/**
 * Verify a packet with nothing but the packet (and, for proofs, the pinned verifier): the outsider
 * verifier. A replay certificate is refolded from its facts; a proof certificate's receipts are
 * checked by the pinned verifier WASM; a linked consent is replayed from the source's outbox.
 * Throws on any mismatch; never consults a service.
 */
export async function verifyPageObservation(packet: PageObservationPacket, options: VerifyPageObservationOptions = {}): Promise<PageObservationVerdict> {
  const certificate = normalizePageCertificate(packet.certificate)
  if (options.source !== undefined && certificate.source !== options.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  await loadPacket(packet, cas)
  const id = await putPageCertificate(cas, certificate)
  const genesis = await readGenesis(cas, certificate)
  const sandbox = await sandboxFor(options.sandbox)
  const consent = await verifyConsent(cas, certificate, sandbox)
  let verdict: Omit<PageObservationVerdict, 'consent'>
  if (isAttested(certificate)) {
    const statement = (await readNode(cas, parseCasRef(certificate.page.statementRef))).bytes
    const s = readAttestationStatement(statement)
    const digest = coverageDigest(s.coverage)
    if (s.source !== certificate.source || s.domain !== certificate.page.domain || s.finality !== (certificate.page.finality ?? null) ||
        canonicalJson(s.projection as unknown as JsonValue) !== canonicalJson(certificate.projection as unknown as JsonValue) ||
        digest !== certificate.coverage.facts || s.coverage.length !== certificate.coverage.count ||
        canonicalJson(s.result) !== canonicalJson(certificate.result.value)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    // The log declares how many must attest
    if (consent?.quorum === undefined) throw new Error('PAGE_OBSERVATION_ATTESTATION_UNDECLARED')
    const authority = await readAuthorityManifest(cas, certificate, genesis)
    const finality = certificate.page.finality === undefined ? null : await checkFinality(cas, certificate.page.genesisRef, certificate.page.domain, certificate.page.finality, s.coverage, authority)
    // Only enumerated holders attest: an unbounded subject (`@anyone`) admits no one by itself
    const eligible = attestersAt(genesis, authority, certificate.page.domain, finality?.cut ?? Number.MAX_SAFE_INTEGER).map(p => hexToBytes(p))
    await verifyAttestationQuorum({ statement, k: consent.quorum, eligible, attestations: await readAttestations(cas, certificate) },
      options.attestWasm === undefined ? {} : { wasm: options.attestWasm })
    verdict = { id, source: certificate.source, domain: certificate.page.domain, projection: certificate.projection, result: certificate.result,
      coverage: { ids: [...s.coverage], count: s.coverage.length, digest }, evidence: 'attested', finality }
  } else if (isProof(certificate)) {
    const label = domainLabel(domainSpecOf(genesis, certificate.page.domain))
    const fuel = new FuelMeter(8_000_000)
    const bundle = await readPageSequenceProof(cas, certificate.proof, fuel)
    // The verifier the source's registry names for this coverage: the certificate must name it,
    // and the bytes run must be it
    const entry = options.resolveVerifier !== undefined ? options.resolveVerifier(readPageSequenceJournal(bundle.projection.journal).coverage)
      : proofVerifierAt(genesisRegistersOf(genesis), GENESIS_POSITION)
    if (entry.registry !== 'proof') throw new Error('REGISTRY_NAME_UNKNOWN')
    if (certificate.proof.verifierRef !== entry.ref) throw new Error('PAGE_OBSERVATION_VERIFIER_UNREGISTERED')
    // This client embeds one verifier build; another registered one does not run here
    if (entry.ref !== SEQUENCE_VERIFIER_CAS_REF) throw new Error('PAGE_OBSERVATION_VERIFIER_UNSUPPORTED')
    if (options.verifierModules === undefined) {
      if (options.verifierWasm === undefined) throw new Error('PAGE_OBSERVATION_VERIFIER_REQUIRED')
      if (casRef(computeCasHash(options.verifierWasm, [])) !== entry.ref) throw new Error('PAGE_OBSERVATION_VERIFIER_MISMATCH')
    }
    const statement = await verifyPageSequenceProof(bundle, { source: certificate.source, label, program: certificate.projection.program }, {
      fuel, maxMemoryBytes: 32 * 1024 * 1024,
      ...(options.verifierWasm === undefined ? {} : { wasm: options.verifierWasm }),
      ...(options.verifierModules === undefined ? {} : { precompiledModules: options.verifierModules }),
    })
    const digest = coverageDigest(statement.coverage)
    if (digest !== certificate.coverage.facts || statement.coverage.length !== certificate.coverage.count ||
        canonicalJson(normalizeJsonValue(statement.output)) !== canonicalJson(certificate.result.value)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    verdict = { id, source: certificate.source, domain: certificate.page.domain, projection: certificate.projection, result: certificate.result,
      coverage: { ids: [...statement.coverage], count: statement.coverage.length, digest }, evidence: 'page-proof', finality: null }
  } else if (!isFoldReplay(certificate)) {
    const label = domainLabel(domainSpecOf(genesis, certificate.page.domain))
    const facts = await readSequenceFacts(cas, certificate)
    if (facts.length !== certificate.coverage.count) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    const statement = await replayPageSequence({
      source: certificate.source, label, program: certificate.projection.program, genesis: encodeKernelCbor(genesis),
      facts: facts.map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })),
    }, { ...(options.replayWasm === undefined ? {} : { wasm: options.replayWasm }), ...(options.replayModule === undefined ? {} : { module: options.replayModule }) })
    const digest = coverageDigest(statement.coverage)
    if (digest !== certificate.coverage.facts || statement.coverage.length !== certificate.coverage.count ||
        canonicalJson(normalizeJsonValue(statement.output)) !== canonicalJson(certificate.result.value)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    const finality = certificate.page.finality === undefined ? null : await checkFinality(cas, certificate.page.genesisRef, certificate.page.domain, certificate.page.finality, statement.coverage, null)
    verdict = { id, source: certificate.source, domain: certificate.page.domain, projection: certificate.projection, result: certificate.result,
      coverage: { ids: [...statement.coverage], count: statement.coverage.length, digest }, evidence: 'replay', finality }
  } else {
    const { authority, facts } = await readManifest(cas, certificate)
    if (authority.length + facts.length !== certificate.coverage.count) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    const folded = await foldPageDomain({ genesis, domain: certificate.page.domain, authority, facts, cas, sandbox })
    const result = await projectFolded(folded, certificate.projection)
    if (canonicalJson(result) !== canonicalJson(certificate.result)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    const ids = [...folded.authorityKey === '' ? [] : folded.authorityKey.split(','), ...folded.domainIds].sort()
    verdict = { id, source: certificate.source, domain: certificate.page.domain, projection: certificate.projection, result: certificate.result,
      coverage: { ids, count: ids.length, digest: certificate.coverage.facts }, evidence: 'replay', finality: null }
  }
  if (options.recipient !== undefined && (consent === null || (consent.to !== '*' && !consent.to.includes(options.recipient)))) throw new Error('PAGE_OBSERVATION_NOT_CONSENTED')
  return { ...verdict, consent }
}

function coverageDigest(ids: readonly string[]): string {
  return casRef(computeCasHash(utf8(canonicalJson({ format: 'chronolog-coverage/v1', ids: [...ids] }))))
}

/** The knowledge a verdict joins into: per source, domain and evidence kind (their coverage sets differ). */
export function pageKnowledgeKey(certificate: PageObservationCertificate): string {
  const c = normalizePageCertificate(certificate)
  // A page-sequence statement (proved or replayed) covers the domain's facts; a fold replay also the authority domain's
  return `${c.source}:${isFoldReplay(c) ? 'page' : 'page-sequence'}:${c.page.domain}`
}

/** How a verified coverage relates to everything known of its source: usable only when it covers it all. */
export function pageCoverageStatus(coverage: readonly string[], known: readonly string[]): 'sufficient' | 'behind' | 'incomparable' {
  const relation = observationCoverageRelation(coverage, known)
  return relation === 'equal' || relation === 'superset' ? 'sufficient' : relation === 'subset' ? 'behind' : 'incomparable'
}

// ── Transport encoding ──

/** A packet as JSON text (nodes base64), for pasting, files and URLs. */
export function encodePageObservationPacket(packet: PageObservationPacket): string {
  return JSON.stringify({ format: 'chronolog-page-observation-packet/v1', certificate: normalizePageCertificate(packet.certificate),
    nodes: packet.nodes.map(n => [n.hash, bytesToBase64(n.bytes)]) })
}

export function decodePageObservationPacket(text: string): PageObservationPacket {
  if (typeof text !== 'string' || text.length > PAGE_OBSERVATION_MAX_PACKET_BYTES * 2) throw new Error('PAGE_OBSERVATION_PACKET_INVALID')
  const raw = record(JSON.parse(text), 'PAGE_OBSERVATION_PACKET_INVALID')
  exactKeys(raw, ['format', 'certificate', 'nodes'], 'PAGE_OBSERVATION_PACKET_INVALID')
  if (raw.format !== 'chronolog-page-observation-packet/v1' || !Array.isArray(raw.nodes)) throw new Error('PAGE_OBSERVATION_PACKET_INVALID')
  const nodes = (raw.nodes as unknown[]).map(n => {
    if (!Array.isArray(n) || n.length !== 2 || typeof n[0] !== 'string' || !HASH.test(n[0]) || typeof n[1] !== 'string') throw new Error('PAGE_OBSERVATION_PACKET_INVALID')
    return { hash: n[0], bytes: base64ToBytes(n[1]) }
  })
  return { certificate: normalizePageCertificate(raw.certificate), nodes }
}

/** Whether every link of every node is in the packet (a complete closure). */
export function pagePacketComplete(packet: PageObservationPacket): boolean {
  const held = new Set(packet.nodes.map(n => n.hash))
  return packet.nodes.every(n => decodeCasNode(n.bytes).links.every(l => held.has(l)))
}
