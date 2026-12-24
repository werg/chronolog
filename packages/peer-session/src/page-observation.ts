import { isBatch } from './batch-config.js'
import { exactNames, needsTrackedBindingSync, syncTrackedBinding } from './release-migration.js'
/**
 * Verified observations of a page log (docs/PAGE_OBSERVATIONS.md): a result bound to an exact set of
 * signed facts, checked by replaying them through the page's own fold code.
 * Nothing here reads a notary receipt, a service watermark or a service cursor: order and authority
 * positions come from what the authors signed (the date, then the id).
 */
import { decodeWholeEntry, encodeWholeEntry, type WholeEntry } from './entry-log.js'
import { idOfKey, keyInNode, keysBeside, putKeys } from './log-keys.js'
import { factFuelOf, foldEngineOptionsOf } from './domain-records.js'
import { base64ToBytes, bytesToBase64, bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { DomainFoldEngine, type AuthorityOracle } from '@chronolog/kernel'
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, ContentAddressedStore, decodeCasNode, MemoryBytesStore, parseCasRef } from '@chronolog/records'
// Each from its own module: the package index brings the process runtimes too
import type { ReducerSandbox } from '@chronolog/materializer'
import { normalizeObservationProjection, observationCoverageRelation, projectObservation, type ObservationProjection } from '@chronolog/materializer/observation-projection'
import { MissingDependencyError } from '@chronolog/materializer/sandbox-errors'
import { AUTHORITY_DOMAIN, prepareAuthorityHooks, type BindRegister } from './datalog-authority.js'
import { compareAuthored } from './log-entries.js'
import { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, ModulePrograms, queryTopics } from './log-programs.js'
import { familyAdmission, familyRootOf, genesisRecordOf } from './log-session-genesis.js'
import { BATCH_INTERPRETER_REF } from './program-registry.js'
import type { DomainLogGenesis, DomainRecord } from './log-session-types.js'
import { pageConsentProjection, PAGE_OUTBOX_TOPIC } from './page-outbox-program.js'
import { genesisBytes, readGenesis } from './genesis-parts.js'

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
/** Facts one certificate covers (authority and observed domain together). */
export const PAGE_OBSERVATION_MAX_FACTS = 8192
/** A packet's nodes, together. */
export const PAGE_OBSERVATION_MAX_PACKET_BYTES = 64 * 1024 * 1024
const MAX_NODE_BYTES = 8 * 1024 * 1024

/** A projection a page replay evaluates: a JSON path into a topic's state, or the topic program's `query`. */
export type PageObservationProjection = Extract<ObservationProjection, { readonly kind: 'json-path' | 'query' }>

/** A certificate: the result of `projection` over the observed domain, folded from exactly `factsRef`'s facts. */
export interface PageObservationCertificate {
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
}

/** What a verification established. It says nothing about completeness. */
export interface PageObservationVerdict {
  readonly id: string
  readonly source: string
  readonly domain: string
  readonly projection: PageObservationProjection
  readonly result: { readonly present: boolean; readonly value: JsonValue }
  /** Covered fact ids, sorted, their count and the coverage commitment. */
  readonly coverage: { readonly ids: readonly string[]; readonly count: number; readonly digest: string }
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

/** What a source's consent names: the export's domain and projection. */
export function pageExportDigest(domain: string, projection: PageObservationProjection): string {
  return bytesToHex(sha256Sync(utf8(canonicalJson({ format: 'chronolog-page-export/v1', domain, projection: normalizePageProjection(projection) } as unknown as JsonValue))))
}

const isRef = (v: unknown): v is string => typeof v === 'string' && REF.test(v)
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= PAGE_OBSERVATION_MAX_FACTS
const isDomain = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 128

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
  exactKeys(c, ['format', 'source', 'page', 'projection', 'coverage', ...consent, 'result'])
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

/** Every content node a certificate names (its links). */
const certificateLinks = (c: PageObservationCertificate): string[] =>
  [...new Set([c.page.genesisRef, c.page.factsRef, ...(c.consent === undefined ? [] : [c.consent])].map(parseCasRef))].sort()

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
  /** The whole keys of those who signed them, one node each (`putKeys`). */
  readonly keys: readonly string[]
  /** Content of the observed domain's programs (modules and imports), so the closure replays. */
  readonly programs: readonly string[]
}

/** A domain's facts in authored order, duplicates dropped. */
export function authoredOrder(facts: readonly WholeEntry[]): WholeEntry[] {
  const rows = new Map<string, { fact: WholeEntry; id: string; t: number }>()
  for (const fact of facts) {
    const { id, head } = fact.said
    if (!rows.has(id)) rows.set(id, { fact, id, t: head.at! })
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

function oracleOf(view: LogAuthorityView, spec: DomainRecord): AuthorityOracle {
  return {
    reservedTopic: (name, position) => view.reservedTopic(name, position),
    can: (principalHex, action, resource, position) => view.can(principalHex, action, resource, position),
    isSealed: (capability, resource, position) => view.isSealed(capability, resource, position),
    grants: position => view.grants(position),
    declaredCapabilities: position => view.declaredCapabilities(position),
    guest: (fact, topic, position, timeMs) => view.guest(fact, topic, spec.domain, position, timeMs),
    account: (principalHex, position) => view.account(principalHex, position),
    approved: (entry, topic, position) => view.approved(entry, topic, position),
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
  readonly authority: readonly WholeEntry[]
  readonly facts: readonly WholeEntry[]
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
  // Their signatures were checked where they came in (`decodeWholeEntry`)
  if ([...authority, ...facts].some(({ said }) => familyAdmission(said, genesis) !== null)) throw new Error('PAGE_OBSERVATION_FACT_OUT_OF_SCOPE')
  const authorityKey = authority.map(f => f.said.id).join(','), domainIds = facts.map(f => f.said.id)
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
    const entries = authority.map(f => f.said)
    await prepareAuthorityHooks({ entries })
    view.ingest(entries)
    programs = new ModulePrograms({ logId: genesis.logId, cas: input.cas, sandbox: input.sandbox })
    engine = new DomainFoldEngine(foldEngineOptionsOf(spec, { logId: genesis.logId, familyRootLogId: familyRootOf(genesis) }))
  }
  const oracle = oracleOf(view, spec)
  for (const { said: entry } of facts.slice(start)) {
    // A withdrawn fact never happened: the covered set's latest withdrawals apply wherever it stands
    if (view.withdrawn(domain, entry.id)) continue
    const at = entry.head.at!
    await syncBindings(engine, view, programs, domain, at)
    await engine.fold([{ entry, authorityPosition: at, authority: oracle }])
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
  readonly authority: readonly WholeEntry[]
  readonly facts: readonly WholeEntry[]
  readonly programCas: ContentAddressedStore
  readonly sandbox: ReducerSandbox
  readonly consent?: PageObservationPacket
}): Promise<PageObservationPacket> {
  const projection = normalizePageProjection(input.projection)
  const folded = await foldPageDomain({ ...input, cas: input.programCas, reuse: false })
  const result = await projectFolded(folded, projection)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesisHash = await cas.put(genesisBytes(input.genesis), [], 'public')
  const section = async (domain: string, facts: readonly WholeEntry[]) => ({ domain, facts: await Promise.all(authoredOrder(facts).map(f => cas.put(encodeWholeEntry(f), [], 'public'))) })
  const programs = programContent(folded.view.bindings(Number.MAX_SAFE_INTEGER).values(), input.domain)
  for (const h of programs) await copyClosure(input.programCas, cas, h)
  const manifest: FactSetManifest = {
    format: 'chronolog-page-facts/v1', source: input.genesis.logId,
    domains: [await section(AUTHORITY_DOMAIN, input.authority), await section(input.domain, input.facts)],
    keys: await putKeys(cas, [...input.authority, ...input.facts].flatMap(f => f.keys)),
    programs,
  }
  const count = manifest.domains.reduce((n, d) => n + d.facts.length, 0)
  const links = [...new Set([...manifest.domains.flatMap(d => d.facts), ...manifest.keys, ...programs])].sort()
  const factsHash = await cas.put(utf8(canonicalJson(manifest as unknown as JsonValue)), links, 'public')
  const consent = await addPacket(cas, input.consent)
  return packetOf(cas, normalizePageCertificate({
    format: 'chronolog-page-observation/v1', source: input.genesis.logId,
    page: { profile: 'page-replay/v1', genesisRef: casRef(genesisHash), domain: input.domain, factsRef: casRef(factsHash) },
    projection, coverage: { facts: casRef(factsHash), count }, ...(consent === undefined ? {} : { consent }), result,
  }))
}

async function copyClosure(from: ContentAddressedStore, to: ContentAddressedStore, root: string): Promise<void> {
  const nodes = await from.collectSubgraph([root], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: PAGE_OBSERVATION_MAX_PACKET_BYTES })
  if (!nodes.some(n => n.hash === root)) throw new MissingDependencyError(root, 'cas')
  await to.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
}

// ── Verifying ──

async function readManifest(cas: ContentAddressedStore, c: PageObservationCertificate) {
  const node = await readNode(cas, parseCasRef(c.page.factsRef))
  const m = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)), 'PAGE_OBSERVATION_FACTS_INVALID')
  exactKeys(m, ['format', 'source', 'domains', 'keys', 'programs'], 'PAGE_OBSERVATION_FACTS_INVALID')
  if (m.format !== 'chronolog-page-facts/v1' || m.source !== c.source || !Array.isArray(m.domains) || m.domains.length !== 2 ||
      [m.keys, m.programs].some(list => !Array.isArray(list) || list.some(h => typeof h !== 'string' || !HASH.test(h)))) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const sections = (m.domains as unknown[]).map(raw => {
    const s = record(raw, 'PAGE_OBSERVATION_FACTS_INVALID')
    exactKeys(s, ['domain', 'facts'], 'PAGE_OBSERVATION_FACTS_INVALID')
    if (typeof s.domain !== 'string' || !Array.isArray(s.facts) || s.facts.some(h => typeof h !== 'string' || !HASH.test(h))) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
    return { domain: s.domain, facts: s.facts as string[] }
  })
  if (sections[0]!.domain !== AUTHORITY_DOMAIN || sections[1]!.domain !== c.page.domain) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const links = [...new Set([...sections.flatMap(s => s.facts), ...(m.keys as string[]), ...(m.programs as string[])])].sort()
  if (canonicalJson(links) !== canonicalJson([...node.links])) throw new Error('PAGE_OBSERVATION_FACTS_INVALID')
  const keys = await Promise.all((m.keys as string[]).map(async h => keyInNode((await readNode(cas, h)).bytes) ?? (() => { throw new Error('PAGE_OBSERVATION_FACTS_INVALID') })()))
  const keyOf = keysBeside(keys)
  const read = async (domain: string, hashes: readonly string[]) => {
    const out: WholeEntry[] = []
    for (const h of hashes) {
      const whole = await decodeWholeEntry((await readNode(cas, h)).bytes, c.source, domain, keyOf)
      if (whole === null) throw new Error('PAGE_OBSERVATION_FACT_SIGNATURE')
      out.push(whole)
    }
    // The listed order must be the authored order: one canonical fact set per set of facts
    const ordered = authoredOrder(out)
    if (ordered.length !== out.length || ordered.some((f, i) => f !== out[i])) throw new Error('PAGE_OBSERVATION_FACTS_NOT_CANONICAL')
    return out
  }
  const authority = await read(AUTHORITY_DOMAIN, sections[0]!.facts), facts = await read(c.page.domain, sections[1]!.facts)
  // Those who signed them, each once and nobody else, in the order of their nodes
  const signed = new Set([...authority, ...facts].flatMap(f => f.keys).map(idOfKey))
  if (signed.size !== keys.length || keys.some(key => !signed.has(idOfKey(key))) || (m.keys as string[]).some((h, i, all) => i > 0 && h <= all[i - 1]!)) throw new Error('PAGE_OBSERVATION_FACTS_NOT_CANONICAL')
  return { authority, facts, programs: m.programs as string[] }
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
  /** Reject unless the certificate's source is this log id. */
  readonly source?: string
  /** Reject unless the source consented to share this export with this page log (`PAGE_OBSERVATION_NOT_CONSENTED`). */
  readonly recipient?: string
}

async function sourceGenesis(cas: ContentAddressedStore, c: PageObservationCertificate): Promise<DomainLogGenesis> {
  const node = await readNode(cas, parseCasRef(c.page.genesisRef))
  if (node.links.length !== 0) throw new Error('PAGE_OBSERVATION_GENESIS_INVALID')
  const genesis = readGenesis(node.bytes)
  if (genesis.logId !== c.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  return genesis
}

/** The consent a certificate links: a replay of the source's outbox consent query for an export of this domain and projection. */
async function verifyConsent(cas: ContentAddressedStore, c: PageObservationCertificate, sandbox: ReducerSandbox): Promise<PageConsent | null> {
  if (c.consent === undefined) return null
  const node = await readNode(cas, parseCasRef(c.consent))
  const nested = normalizePageCertificate(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)))
  if (pageObservationId(nested) !== c.consent || nested.consent !== undefined || nested.source !== c.source ||
      nested.projection.kind !== 'query' || nested.projection.topic !== PAGE_OUTBOX_TOPIC) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  const input = record(nested.projection.input, 'PAGE_OBSERVATION_CONSENT_INVALID')
  if (typeof input.consent !== 'string' || canonicalJson(nested.projection as unknown as JsonValue) !== canonicalJson(pageConsentProjection(input.consent))) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  const verdict = await verifyPageObservation({ certificate: nested, nodes: [] }, { cas, sandbox })
  if (!verdict.result.present || verdict.result.value === null) throw new Error('PAGE_OBSERVATION_CONSENT_WITHDRAWN')
  const v = record(verdict.result.value, 'PAGE_OBSERVATION_CONSENT_INVALID')
  if (v.name !== input.consent || v.export !== pageExportDigest(c.page.domain, c.projection) || typeof v.at !== 'number') throw new Error('PAGE_OBSERVATION_CONSENT_MISMATCH')
  const to = v.to === '*' ? '*' : Array.isArray(v.to) && v.to.every(t => typeof t === 'string' && HASH.test(t)) ? v.to as string[] : null
  if (to === null) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
  return { name: input.consent, export: v.export, to, at: v.at }
}

/**
 * Verify a packet with nothing but the packet: the outsider verifier. Its facts are folded again, and
 * a linked consent is replayed from the source's outbox. Throws on any mismatch; never consults a service.
 */
export async function verifyPageObservation(packet: PageObservationPacket, options: VerifyPageObservationOptions = {}): Promise<PageObservationVerdict> {
  const certificate = normalizePageCertificate(packet.certificate)
  if (options.source !== undefined && certificate.source !== options.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  await loadPacket(packet, cas)
  const id = await putPageCertificate(cas, certificate)
  const genesis = await sourceGenesis(cas, certificate)
  const sandbox = await sandboxFor(options.sandbox)
  const consent = await verifyConsent(cas, certificate, sandbox)
  const { authority, facts } = await readManifest(cas, certificate)
  if (authority.length + facts.length !== certificate.coverage.count) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
  const folded = await foldPageDomain({ genesis, domain: certificate.page.domain, authority, facts, cas, sandbox })
  const result = await projectFolded(folded, certificate.projection)
  if (canonicalJson(result) !== canonicalJson(certificate.result)) throw new Error('PAGE_OBSERVATION_STATEMENT_MISMATCH')
  if (options.recipient !== undefined && (consent === null || (consent.to !== '*' && !consent.to.includes(options.recipient)))) throw new Error('PAGE_OBSERVATION_NOT_CONSENTED')
  const ids = [...folded.authorityKey === '' ? [] : folded.authorityKey.split(','), ...folded.domainIds].sort()
  return { id, source: certificate.source, domain: certificate.page.domain, projection: certificate.projection, result: certificate.result,
    coverage: { ids, count: ids.length, digest: certificate.coverage.facts }, consent }
}

/** The knowledge a verdict joins into: what is known of a source's domain. */
export function pageKnowledgeKey(certificate: PageObservationCertificate): string {
  const c = normalizePageCertificate(certificate)
  return `${c.source}:${c.page.domain}`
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
