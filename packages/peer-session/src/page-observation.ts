/**
 * Verified observations of a page log (docs/PAGE_OBSERVATIONS.md): a result bound to an exact set of
 * signed facts, checked by replaying them through the page's own fold code or by a sequence proof.
 * Nothing here reads a notary receipt, a service watermark or a service cursor: order and authority
 * positions come from what the authors signed (`(authorTime, factId)`).
 */
import { base64ToBytes, bytesToBase64, utf8 } from '@chronolog/canonical'
import { computeFactId, decodeKernelCbor, decodeSignedFact, DomainFoldEngine, encodeKernelCbor, encodeSignedFact, verifySignedFact,
  type AuthorityOracle, type SignedFact } from '@chronolog/kernel'
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, ContentAddressedStore, decodeCasNode, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import {
  MissingDependencyError, normalizeObservationCertificate, normalizeObservationProjection, observationCoverage, observationCoverageRelation,
  observationId, observationKnowledgeDomain, projectObservation, putObservationCertificate, SEQUENCE_VERIFIER_CAS_REF, verifyProofObservation,
  type ObservationProjection, type ProofObservationCertificate, type ReducerSandbox,
} from '@chronolog/materializer'
import { AUTHORITY_DOMAIN, genesisLogId, type BindRegister } from './datalog-authority.js'
import { compareAuthored } from './log-entries.js'
import { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, ModulePrograms } from './log-programs.js'
import { AUTHORITY_SPEC, targetMatchesLog } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainSpec } from './log-session-types.js'

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
/** Facts one certificate covers (authority and observed domain together). */
export const PAGE_OBSERVATION_MAX_FACTS = 8192
/** A packet's nodes, together. */
export const PAGE_OBSERVATION_MAX_PACKET_BYTES = 64 * 1024 * 1024
const MAX_NODE_BYTES = 8 * 1024 * 1024

/** A projection a page replay evaluates: a JSON path into a topic's state, or the topic program's `query`. */
export type PageObservationProjection = Extract<ObservationProjection, { readonly kind: 'json-path' | 'query' }>

/** A replay certificate: the result of `projection` over the observed domain, folded from exactly `factsRef`'s facts. */
export interface PageReplayCertificate {
  readonly format: 'chronolog-page-observation/v1'
  /** The source log id (`genesisLogId` of the genesis node). */
  readonly source: string
  readonly page: { readonly profile: 'page-replay/v1'; readonly genesisRef: string; readonly domain: string; readonly factsRef: string }
  readonly projection: PageObservationProjection
  readonly coverage: { readonly facts: string; readonly count: number }
  readonly result: { readonly present: boolean; readonly value: JsonValue }
}

/** Either evidence kind a page shares: replay of its facts, or a sequence proof (the existing proof certificate). */
export type PageObservationCertificate = PageReplayCertificate | ProofObservationCertificate

/** A content node of a packet (canonical encoded CAS node bytes). */
export interface PageObservationNode { readonly hash: string; readonly bytes: Uint8Array }

/** A certificate and the content nodes needed to verify it. Any transport may carry it; none is trusted. */
export interface PageObservationPacket {
  readonly certificate: PageObservationCertificate
  readonly nodes: readonly PageObservationNode[]
}

/** What a verification established. It says nothing about completeness or recipient consent. */
export interface PageObservationVerdict {
  readonly id: string
  readonly source: string
  /** The observed domain of a replay certificate; `null` for a proof (its program names its rows). */
  readonly domain: string | null
  readonly projection: ObservationProjection
  readonly result: { readonly present: boolean; readonly value: JsonValue }
  /** Covered fact (or operation) ids, sorted, their count and the coverage commitment. */
  readonly coverage: { readonly ids: readonly string[]; readonly count: number; readonly digest: string }
  readonly evidence: 'replay' | 'sequence-proof'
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

function isReplay(raw: unknown): boolean {
  return raw !== null && typeof raw === 'object' && (raw as { format?: unknown }).format === 'chronolog-page-observation/v1'
}

/** The canonical form of a certificate; anything else (extra fields, bad refs, a projection a page can't replay) throws. */
export function normalizePageCertificate(raw: unknown): PageObservationCertificate {
  if (!isReplay(raw)) {
    const c = normalizeObservationCertificate(raw)
    if (!('proof' in c)) throw new Error('PAGE_OBSERVATION_EVIDENCE_UNSUPPORTED')
    return c
  }
  const c = record(raw)
  exactKeys(c, ['format', 'source', 'page', 'projection', 'coverage', 'result'])
  const page = record(c.page), coverage = record(c.coverage), result = record(c.result)
  exactKeys(page, ['profile', 'genesisRef', 'domain', 'factsRef'])
  exactKeys(coverage, ['facts', 'count'])
  exactKeys(result, ['present', 'value'])
  if (typeof c.source !== 'string' || !HASH.test(c.source) || page.profile !== 'page-replay/v1' ||
      typeof page.genesisRef !== 'string' || !REF.test(page.genesisRef) || typeof page.factsRef !== 'string' || !REF.test(page.factsRef) ||
      typeof page.domain !== 'string' || page.domain.length === 0 || page.domain.length > 128 ||
      coverage.facts !== page.factsRef || typeof coverage.count !== 'number' || !Number.isSafeInteger(coverage.count) ||
      coverage.count < 0 || coverage.count > PAGE_OBSERVATION_MAX_FACTS || typeof result.present !== 'boolean') throw new Error('PAGE_OBSERVATION_INVALID')
  const value = normalizeJsonValue(result.value)
  if (!result.present && value !== null) throw new Error('PAGE_OBSERVATION_ABSENCE_INVALID')
  return {
    format: 'chronolog-page-observation/v1', source: c.source,
    page: { profile: 'page-replay/v1', genesisRef: page.genesisRef, domain: page.domain, factsRef: page.factsRef },
    projection: normalizePageProjection(c.projection),
    coverage: { facts: page.factsRef, count: coverage.count },
    result: { present: result.present, value },
  }
}

const replayLinks = (c: PageReplayCertificate): string[] => [...new Set([parseCasRef(c.page.genesisRef), parseCasRef(c.page.factsRef)])].sort()

/** A certificate's id: the content hash of its canonical JSON, linking what it names. */
export function pageObservationId(raw: PageObservationCertificate): string {
  const c = normalizePageCertificate(raw)
  if (!('page' in c)) return observationId(c)
  return casRef(computeCasHash(utf8(canonicalJson(c as unknown as JsonValue)), replayLinks(c)))
}

async function putPageCertificate(cas: ContentAddressedStore, raw: PageObservationCertificate): Promise<string> {
  const c = normalizePageCertificate(raw)
  if (!('page' in c)) return putObservationCertificate(cas, c)
  return casRef(await cas.put(utf8(canonicalJson(c as unknown as JsonValue)), replayLinks(c), 'public'))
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
    for (const ref of [b.module, ...Object.values(b.imports)]) {
      const h = contentHash(ref)
      if (h !== null) out.add(h)
    }
  }
  return [...out].sort()
}

// ── Replay ──

function domainSpecOf(genesis: DomainLogGenesis, domain: string): DomainSpec {
  if (domain === AUTHORITY_DOMAIN) return AUTHORITY_SPEC
  const spec = genesis.domains.find(d => d.domain === domain)
  if (spec === undefined) throw new Error(`PAGE_OBSERVATION_UNKNOWN_DOMAIN:${domain}`)
  return spec
}

function checkFacts(genesis: DomainLogGenesis, spec: DomainSpec, facts: readonly SignedFact[]): void {
  for (const fact of facts) {
    if (fact.label !== spec.label || !targetMatchesLog(fact.target, genesis)) throw new Error('PAGE_OBSERVATION_FACT_OUT_OF_SCOPE')
    if (!verifySignedFact(fact)) throw new Error('PAGE_OBSERVATION_FACT_SIGNATURE')
  }
}

function oracleOf(view: LogAuthorityView): AuthorityOracle {
  return {
    can: (principalHex, action, resource, position) => view.can(principalHex, action, resource, position),
    isSealed: (capability, resource, position) => view.isSealed(capability, resource, position),
    grants: position => view.grants(position),
    guest: (fact, topic, position, timeMs) => view.guest(fact, topic, position, timeMs),
    account: (principalHex, position) => view.account(principalHex, position),
    // A withdrawn fact never happened: the covered set's latest withdrawals apply wherever it stands
    withdrawn: factId => view.withdrawn(factId, Number.MAX_SAFE_INTEGER),
    fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }),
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
  for (const b of view.bindings(atMs).values()) {
    if (b.domain !== domain) continue
    if (engine.getBinding(b.topic) === b.programHash && engine.hasProgram(b.programHash)) continue
    if (bindingDerivations(b) !== null) throw new Error('PAGE_OBSERVATION_UNSUPPORTED:derivations')
    const missing = await programs.missing(b)
    if (missing.length > 0) throw new MissingDependencyError(missing[0]!, 'cas')
    const program = programs.forBinding(b)
    if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
    engine.rebind(b.topic, program.hash, b.initialState)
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
  checkFacts(genesis, AUTHORITY_SPEC, authority)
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
    view.ingest(authority)
    programs = new ModulePrograms({ logId: genesis.logId, cas: input.cas, sandbox: input.sandbox })
    engine = new DomainFoldEngine({ domain: spec.domain, label: spec.label, isDefaultDomain: spec.isDefaultDomain, topics: spec.topics })
  }
  const oracle = oracleOf(view)
  for (const fact of facts.slice(start)) {
    const at = fact.authorTime ?? 0
    await syncBindings(engine, view, programs, domain, at)
    // Settled evaluation: the covered set is the whole input of this fold
    await engine.applyBatch({ facts: [fact], authorityPosition: at, authority: oracle, statementTimeMs: at, isSettled: true })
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
  if (!engine.topics.has(p.topic)) return { present: false, value: null }
  if (p.kind === 'json-path') {
    const state = engine.getTopicState(p.topic)
    if (state === undefined) return { present: false, value: null }
    return projectObservation({ [p.topic]: normalizeJsonValue(structuredClone(state)) }, p)
  }
  const hash = engine.getBinding(p.topic)
  const program = hash === undefined ? undefined : folded.programs.get(hash, engine.domain)
  if (program === undefined) throw new Error(`PAGE_OBSERVATION_TOPIC_NOT_QUERYABLE:${p.topic}`)
  const topics: Record<string, unknown> = {}
  for (const [t, v] of engine.topicStates()) topics[t] = v === undefined ? undefined : structuredClone(v)
  const state = engine.getTopicState(p.topic)
  const value = await program.query(state === undefined ? undefined : structuredClone(state), p.input, {
    topics, topicPrograms: new Map(engine.topicPrograms()), label: engine.label,
    authorityGrants: view.grants(Number.MAX_SAFE_INTEGER), foldHeads: engine.foldHeads(),
  })
  return { present: true, value: normalizeJsonValue(value ?? null) }
}

// ── Producing ──

/**
 * Prepare a replay certificate over the given facts, in a fresh content store: the genesis node, one
 * node per fact, the fact-set manifest and the observed domain's program content. Returns the packet
 * (certificate and every node it needs). Programs are read from `programCas`.
 */
export async function createPageObservation(input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly projection: PageObservationProjection
  readonly authority: readonly SignedFact[]
  readonly facts: readonly SignedFact[]
  readonly programCas: ContentAddressedStore
  readonly sandbox: ReducerSandbox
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
  const certificate = normalizePageCertificate({
    format: 'chronolog-page-observation/v1', source: input.genesis.logId,
    page: { profile: 'page-replay/v1', genesisRef: casRef(genesisHash), domain: input.domain, factsRef: casRef(factsHash) },
    projection, coverage: { facts: casRef(factsHash), count }, result,
  })
  const root = parseCasRef(await putPageCertificate(cas, certificate))
  const nodes = await cas.collectSubgraph([root], { allowedPartition: 'public', maxNodes: PAGE_OBSERVATION_MAX_FACTS * 2 + 4096, maxBytes: PAGE_OBSERVATION_MAX_PACKET_BYTES })
  return { certificate, nodes: nodes.map(n => ({ hash: n.hash, bytes: n.bytes })) }
}

async function copyClosure(from: ContentAddressedStore, to: ContentAddressedStore, root: string): Promise<void> {
  const nodes = await from.collectSubgraph([root], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: PAGE_OBSERVATION_MAX_PACKET_BYTES })
  if (!nodes.some(n => n.hash === root)) throw new MissingDependencyError(root, 'cas')
  await to.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
}

/** A packet for a proof certificate: the certificate's receipts and journals (never witnesses). */
export async function proofPacket(certificate: ProofObservationCertificate, cas: ContentAddressedStore): Promise<PageObservationPacket> {
  const c = normalizePageCertificate(certificate)
  const root = parseCasRef(await putPageCertificate(cas, c))
  // The pinned verifier is the receiver's own; packets never carry it.
  const nodes = await cas.collectSubgraph([root], { allowedPartition: 'public', maxNodes: 4096, maxBytes: PAGE_OBSERVATION_MAX_PACKET_BYTES })
  return { certificate: c, nodes: nodes.filter(n => casRef(n.hash) !== SEQUENCE_VERIFIER_CAS_REF).map(n => ({ hash: n.hash, bytes: n.bytes })) }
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

const isList = (value: unknown): boolean => Array.isArray(value)

async function loadPacket(packet: PageObservationPacket, cas: ContentAddressedStore): Promise<void> {
  if (!isList(packet.nodes) || packet.nodes.length > PAGE_OBSERVATION_MAX_FACTS * 2 + 8192) throw new Error('PAGE_OBSERVATION_PACKET_INVALID')
  if (packet.nodes.reduce((n, node) => n + node.bytes.byteLength, 0) > PAGE_OBSERVATION_MAX_PACKET_BYTES) throw new Error('PAGE_OBSERVATION_PACKET_TOO_LARGE')
  // Every node is checked against its hash as it is stored: a wrong byte is a different node
  await cas.putManyVerified(packet.nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
}

let defaultSandbox: Promise<ReducerSandbox> | null = null
async function sandboxFor(sandbox: ReducerSandbox | undefined): Promise<ReducerSandbox> {
  if (sandbox !== undefined) return sandbox
  defaultSandbox ??= (async () => {
    const [{ QuickJsSandbox }, { createBuiltinRuntime, sqliteProvider }] = await Promise.all([import('@chronolog/materializer'), import('./builtin-providers.js')])
    return new QuickJsSandbox({ builtins: createBuiltinRuntime({ providers: [sqliteProvider()] }) })
  })()
  return defaultSandbox
}

export interface VerifyPageObservationOptions {
  /** Where the packet's nodes go (default: a fresh in-memory store, so nothing else is read). */
  readonly cas?: ContentAddressedStore
  /** The sandbox replay runs programs in (default: a QuickJS sandbox with SQLite). */
  readonly sandbox?: ReducerSandbox
  /** The pinned sequence verifier's bytes, for proof certificates (checked against `SEQUENCE_VERIFIER_CAS_REF`). */
  readonly verifierWasm?: Uint8Array
  /** Precompiled verifier modules (static Workers). */
  readonly verifierModules?: Readonly<Record<string, WebAssembly.Module>>
  /** Reject unless the certificate's source is this log id. */
  readonly source?: string
}

/**
 * Verify a packet with nothing but the packet (and, for proofs, the pinned verifier): the outsider
 * verifier. A replay certificate is refolded from its facts; a proof certificate's receipts are
 * checked by the pinned verifier WASM. Throws on any mismatch; never consults a service.
 */
export async function verifyPageObservation(packet: PageObservationPacket, options: VerifyPageObservationOptions = {}): Promise<PageObservationVerdict> {
  const certificate = normalizePageCertificate(packet.certificate)
  if (options.source !== undefined && certificate.source !== options.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  await loadPacket(packet, cas)
  const id = await putPageCertificate(cas, certificate)
  if (!('page' in certificate)) {
    if (options.verifierWasm !== undefined && casRef(await cas.put(options.verifierWasm, [], 'public')) !== SEQUENCE_VERIFIER_CAS_REF) throw new Error('PAGE_OBSERVATION_VERIFIER_MISMATCH')
    await verifyProofObservation(certificate, { cas, fuelBudget: 8_000_000, maxMemoryBytes: 32 * 1024 * 1024,
      ...(options.verifierModules === undefined ? {} : { sandboxOptions: { observationProofModules: options.verifierModules } }) })
    const ids = observationCoverage(certificate.coverage)
    return { id, source: certificate.source, domain: null, projection: certificate.projection, result: certificate.result,
      coverage: { ids, count: ids.length, digest: coverageDigest(ids) }, evidence: 'sequence-proof' }
  }
  const genesisNode = await readNode(cas, parseCasRef(certificate.page.genesisRef))
  if (genesisNode.links.length !== 0) throw new Error('PAGE_OBSERVATION_GENESIS_INVALID')
  const genesis = decodeKernelCbor(genesisNode.bytes) as DomainLogGenesis
  if (genesis === null || typeof genesis !== 'object' || genesisLogId(genesis as unknown as Record<string, unknown>) !== certificate.source || genesis.logId !== certificate.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  const { authority, facts } = await readManifest(cas, certificate)
  if (authority.length + facts.length !== certificate.coverage.count) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
  const folded = await foldPageDomain({ genesis, domain: certificate.page.domain, authority, facts, cas, sandbox: await sandboxFor(options.sandbox) })
  const result = await projectFolded(folded, certificate.projection)
  if (canonicalJson(result) !== canonicalJson(certificate.result)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
  const ids = [...folded.authorityKey === '' ? [] : folded.authorityKey.split(','), ...folded.domainIds].sort()
  return { id, source: certificate.source, domain: certificate.page.domain, projection: certificate.projection, result: certificate.result,
    coverage: { ids, count: ids.length, digest: certificate.coverage.facts }, evidence: 'replay' }
}

function coverageDigest(ids: readonly string[]): string {
  return casRef(computeCasHash(utf8(canonicalJson({ format: 'chronolog-coverage/v1', ids: [...ids] }))))
}

/** The knowledge domain a verdict joins into: a replay's source domain, a proof's semantic domain. */
export function pageKnowledgeKey(certificate: PageObservationCertificate): string {
  const c = normalizePageCertificate(certificate)
  return 'page' in c ? `${c.source}:page:${c.page.domain}` : `${c.source}:${observationKnowledgeDomain(c)}`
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
