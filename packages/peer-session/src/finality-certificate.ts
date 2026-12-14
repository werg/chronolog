/**
 * The offline finality certificate (`chronolog-finality-certificate/v1`, SOVEREIGN_DOMAINS.md §8 as
 * agreed with the ledger runtime; docs/VERIFIABLE_SHARING.md, Tier R). It shows that a domain of a
 * log is final through a cut, and which facts the domain's verifier accepted and refused through it,
 * with nothing but CAS content:
 * - the genesis, and for an application domain the authority domain's own certificate (`authority`),
 *   whose cut bounds this one and whose accepted facts fix the signer sets;
 * - per binding segment, the binding and the authority facts that fix it;
 * - the evidence items in the order they were fed to the verifier, and every held fact the decision
 *   ranges over (a prolly map: id -> shown time and aliases);
 * - the decided accepted and refused ids (prolly sets: their roots are the commitments), and the
 *   verifier state after the last item, so certificates chain;
 * - for a public domain of a log that takes guest writes, every held fact itself (`quota.facts`) and
 *   a commitment to the facts the guest limits exclude (`quota.excluded`): the verifier counts them
 *   again (log-guest-quota.ts) and never takes the set from the certificate.
 *
 * Proposal rule: before each evidence item, the proposal is every held fact not yet decided. A
 * decision is kept once made, and the cut only rises.
 *
 * The codec and validator here are the one codec producers and consumers share. The verification is
 * the reference for the `anchor-quorum` binding and the `authored-order` lane; when the pinned wasm
 * verifiers land, they replace its internals and this version stays only as a test oracle.
 */
import { bytesToHex, concatBytes, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { computeFactId, decodeKernelCbor, decodeSignedFact, encodeKernelCbor, encodeSignedFact, verifySignedFact, type SignedFact } from '@chronolog/kernel'
import { buildProllyTree, prollyTreeRoot, rangeProllyEntries, type ProllyEntry } from '@chronolog/prolly'
import { casRef, computeCasHash, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, genesisLogId, opensGuestWrites } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { guestQuotaExcluded, guestQuotaItem, type GuestQuotaItem } from './log-guest-quota.js'
import { AnchorBook, decideDomain, verifyAnchorStatement, type AnchorStatement, type HeldFact, type ResolvedSettlement } from './log-anchors.js'
import { LogAuthorityView } from './log-authority-view.js'
import { authorityGenesisOf, finalityOf, genesisRegistersOf } from './log-session-genesis.js'
import type { DomainLogGenesis } from './log-session-types.js'

export const FINALITY_CERTIFICATE_FORMAT = 'chronolog-finality-certificate/v1'
const DECIDED_DOMAIN = 'chronolog/finality/decided/v1'
const HELD_DOMAIN = 'chronolog/finality/held/v1'
const STATE_FORMAT = 'chronolog/finality/anchor-quorum-state/v1'
const MAX_SEGMENTS = 1024
const MAX_SEGMENT_FACTS = 65_536
const MAX_EVIDENCE = 65_536
const MAX_IDS = 1 << 20
const MAX_NODE_BYTES = 8 * 1024 * 1024

export type FinalityCut =
  | { readonly lane: 'authored-order'; readonly finalThroughMs: number }
  | { readonly lane: 'settled-sequence'; readonly height: number }

export interface FinalitySegment {
  /** The first position the binding holds for (`null`: from the genesis). */
  readonly from: number | null
  /** The verifier binding, as canonical CBOR value: what the segment's authority facts fix. */
  readonly binding: unknown
  /** The authority facts that fix the binding and the signer context, by CAS ref. */
  readonly authority: readonly string[]
}

export interface FinalityCertificate {
  readonly format: typeof FINALITY_CERTIFICATE_FORMAT
  readonly genesis: string
  readonly domain: string
  /** The authority domain's certificate; `null` only when `domain` is the authority domain. */
  readonly authority: string | null
  readonly cut: FinalityCut
  readonly segments: readonly FinalitySegment[]
  /** Evidence items, in the order they were fed to the verifier. */
  readonly evidence: readonly string[]
  /** Prolly map of every held fact the decision ranges over. */
  readonly held: string
  readonly start: null | { readonly checkpoint: string; readonly verifierStateRoot: string }
  readonly decided: { readonly accepted: string; readonly refused: string; readonly count: { readonly accepted: number; readonly refused: number } }
  readonly end: { readonly verifierStateRoot: string }
  /**
   * The guest limits (null: the domain is not public, or the log takes no guest writes at any held
   * fact's time): every held fact by CAS ref, and `excluded`, `finalityExclusionCommitment` of the
   * facts the limits exclude. The verifier derives that set itself; a different commitment refuses.
   */
  readonly quota: null | { readonly facts: readonly string[]; readonly excluded: string }
}

/** A held fact's value: the author time it shows (null: hidden) and its other ids, sorted. */
export interface FinalityHeldFact { readonly shownTime: number | null; readonly aliases?: readonly string[] }

export interface FinalityVerdict {
  readonly cut: FinalityCut
  readonly decided: { readonly accepted: readonly string[]; readonly refused: readonly string[] }
  readonly end: { readonly verifierStateRoot: string }
}

// ── Codec ──

const REF = /^cas:sha256-[0-9a-f]{64}$/u
const ID = /^[0-9a-f]{64}$/u
const fail = (why: string): never => { throw new Error(`FINALITY_CERTIFICATE_INVALID:${why}`) }
const record = (v: unknown, why: string): Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map) ? v as Record<string, unknown> : fail(why)
const exact = (r: Record<string, unknown>, keys: readonly string[], why: string): void => {
  if (Object.keys(r).length !== keys.length || keys.some(k => !Object.hasOwn(r, k))) fail(why)
}
const ref = (v: unknown, why: string): string => typeof v === 'string' && REF.test(v) ? v : fail(why)
const count = (v: unknown, why: string): number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= MAX_IDS ? v : fail(why)
const position = (v: unknown, why: string): number => typeof v === 'number' && Number.isSafeInteger(v) ? v : fail(why)
const refList = (v: unknown, max: number, why: string): string[] => Array.isArray(v) && v.length <= max ? v.map(x => ref(x, why)) : fail(why)

/** The canonical form of a certificate; anything else (an extra field, a bad ref, an unknown lane) throws `FINALITY_CERTIFICATE_INVALID:<why>`. */
export function validateFinalityCertificate(raw: unknown): FinalityCertificate {
  const c = record(raw, 'shape')
  exact(c, ['format', 'genesis', 'domain', 'authority', 'cut', 'segments', 'evidence', 'held', 'start', 'decided', 'end', 'quota'], 'shape')
  if (c.format !== FINALITY_CERTIFICATE_FORMAT) fail('format')
  if (typeof c.domain !== 'string' || c.domain.length === 0 || c.domain.length > 256) fail('domain')
  const domain = c.domain as string
  const authority = c.authority === null ? null : ref(c.authority, 'authority')
  if ((authority === null) !== (domain === AUTHORITY_DOMAIN)) fail('authority')
  const cutRaw = record(c.cut, 'cut')
  let cut: FinalityCut
  if (cutRaw.lane === 'authored-order') {
    exact(cutRaw, ['lane', 'finalThroughMs'], 'cut')
    cut = { lane: 'authored-order', finalThroughMs: position(cutRaw.finalThroughMs, 'cut') }
  } else if (cutRaw.lane === 'settled-sequence') {
    exact(cutRaw, ['lane', 'height'], 'cut')
    cut = { lane: 'settled-sequence', height: count(cutRaw.height, 'cut') }
  } else return fail('cut')
  if (!Array.isArray(c.segments) || c.segments.length < 1 || c.segments.length > MAX_SEGMENTS) fail('segments')
  let last = Number.NEGATIVE_INFINITY
  const segments = (c.segments as unknown[]).map((raw, i): FinalitySegment => {
    const s = record(raw, 'segment')
    exact(s, ['from', 'binding', 'authority'], 'segment')
    if ((i === 0) !== (s.from === null)) fail('segment-from')
    const from = s.from === null ? null : position(s.from, 'segment-from')
    if (from !== null && from <= last) fail('segment-order')
    if (from !== null) last = from
    if (s.binding === undefined || s.binding === null) fail('binding')
    return { from, binding: s.binding, authority: refList(s.authority, MAX_SEGMENT_FACTS, 'segment-authority') }
  })
  const startRaw = c.start === null ? null : record(c.start, 'start')
  if (startRaw !== null) exact(startRaw, ['checkpoint', 'verifierStateRoot'], 'start')
  const decided = record(c.decided, 'decided')
  exact(decided, ['accepted', 'refused', 'count'], 'decided')
  const counts = record(decided.count, 'decided')
  exact(counts, ['accepted', 'refused'], 'decided')
  const end = record(c.end, 'end')
  exact(end, ['verifierStateRoot'], 'end')
  const quotaRaw = c.quota === null ? null : record(c.quota, 'quota')
  if (quotaRaw !== null) {
    exact(quotaRaw, ['facts', 'excluded'], 'quota')
    if (typeof quotaRaw.excluded !== 'string' || !ID.test(quotaRaw.excluded)) fail('quota')
  }
  return {
    format: FINALITY_CERTIFICATE_FORMAT, genesis: ref(c.genesis, 'genesis'), domain, authority, cut, segments,
    evidence: refList(c.evidence, MAX_EVIDENCE, 'evidence'),
    held: ref(c.held, 'held'),
    start: startRaw === null ? null : { checkpoint: ref(startRaw.checkpoint, 'start'), verifierStateRoot: ref(startRaw.verifierStateRoot, 'start') },
    decided: { accepted: ref(decided.accepted, 'decided'), refused: ref(decided.refused, 'decided'), count: { accepted: count(counts.accepted, 'decided'), refused: count(counts.refused, 'decided') } },
    end: { verifierStateRoot: ref(end.verifierStateRoot, 'end') },
    quota: quotaRaw === null ? null : { facts: refList(quotaRaw.facts, MAX_SEGMENT_FACTS, 'quota-facts'), excluded: quotaRaw.excluded as string },
  }
}

/** Canonical CBOR of a valid certificate. */
export function encodeFinalityCertificate(certificate: FinalityCertificate): Uint8Array {
  return encodeKernelCbor(validateFinalityCertificate(certificate))
}

/** Decode and validate; the bytes must be the canonical encoding. */
export function decodeFinalityCertificate(bytes: Uint8Array): FinalityCertificate {
  const certificate = validateFinalityCertificate(decodeKernelCbor(bytes))
  const again = encodeKernelCbor(certificate)
  if (again.length !== bytes.length || again.some((b, i) => b !== bytes[i])) fail('noncanonical')
  return certificate
}

/** The links a certificate node carries: every ref it names. */
function certificateLinks(c: FinalityCertificate): string[] {
  const refs = [c.genesis, c.held, c.decided.accepted, c.decided.refused, ...c.evidence, ...c.segments.flatMap(s => s.authority), ...c.quota?.facts ?? []]
  if (c.authority !== null) refs.push(c.authority)
  if (c.start !== null) refs.push(c.start.checkpoint)
  return [...new Set(refs.map(parseCasRef))].sort()
}

/** Store a certificate as a CAS node linking what it names; returns its ref. */
export async function putFinalityCertificate(cas: ContentAddressedStore, certificate: FinalityCertificate): Promise<string> {
  const c = validateFinalityCertificate(certificate)
  return casRef(await cas.put(encodeKernelCbor(c), certificateLinks(c), 'public'))
}

export function finalityCertificateRef(certificate: FinalityCertificate): string {
  const c = validateFinalityCertificate(certificate)
  return casRef(computeCasHash(encodeKernelCbor(c), certificateLinks(c)))
}

async function node(cas: ContentAddressedStore, r: string, why: string) {
  const n = await cas.get(parseCasRef(r), 'public')
  if (n === null) return fail(`missing:${why}`)
  if (n.bytes.byteLength > MAX_NODE_BYTES) fail(`too-large:${why}`)
  return n
}

export async function readFinalityCertificate(cas: ContentAddressedStore, r: string): Promise<FinalityCertificate> {
  const n = await node(cas, r, 'certificate')
  const c = decodeFinalityCertificate(n.bytes)
  if (finalityCertificateRef(c) !== r) fail('certificate-ref')
  return c
}

// ── Prolly sets and the held map ──

const setEntry = (id: string): ProllyEntry => ({ key: hexToBytes(id), value: encodeKernelCbor(id) })
const heldEntry = (id: string, h: FinalityHeldFact): ProllyEntry => ({ key: hexToBytes(id), value: encodeKernelCbor({ id, ...h }) })

/** A decided set of fact ids, as a hash-keyed prolly tree; returns its root ref. */
export async function putDecidedSet(cas: ContentAddressedStore, ids: Iterable<string>): Promise<string> {
  return casRef(await buildProllyTree(cas, [...ids].map(setEntry), { domain: DECIDED_DOMAIN }))
}

/** Every id of a decided set; the set must be exactly what its root commits to. */
export async function readDecidedSet(cas: ContentAddressedStore, root: string): Promise<string[]> {
  const entries = await rangeProllyEntries(cas, parseCasRef(root), { partition: 'public', limit: MAX_IDS + 1 })
  if (entries.length > MAX_IDS) fail('decided-size')
  const ids = entries.map(e => { const id = decodeKernelCbor(e.value); return typeof id === 'string' && ID.test(id) ? id : fail('decided-entry') })
  if (prollyTreeRoot(ids.map(setEntry), { domain: DECIDED_DOMAIN }) !== parseCasRef(root)) fail('decided-root')
  return ids.sort()
}

export async function putHeldFacts(cas: ContentAddressedStore, held: ReadonlyMap<string, FinalityHeldFact>): Promise<string> {
  const entries = [...held].map(([id, h]) => heldEntry(id, h.aliases === undefined || h.aliases.length === 0 ? { shownTime: h.shownTime } : { shownTime: h.shownTime, aliases: [...new Set(h.aliases)].sort() }))
  return casRef(await buildProllyTree(cas, entries, { domain: HELD_DOMAIN }))
}

export async function readHeldFacts(cas: ContentAddressedStore, root: string): Promise<Map<string, FinalityHeldFact>> {
  const entries = await rangeProllyEntries(cas, parseCasRef(root), { partition: 'public', limit: MAX_IDS + 1 })
  if (entries.length > MAX_IDS) fail('held-size')
  const out = new Map<string, FinalityHeldFact>()
  const aliasOf = new Set<string>()
  for (const e of entries) {
    const v = record(decodeKernelCbor(e.value), 'held-entry')
    const keys = Object.hasOwn(v, 'aliases') ? ['id', 'shownTime', 'aliases'] : ['id', 'shownTime']
    exact(v, keys, 'held-entry')
    if (typeof v.id !== 'string' || !ID.test(v.id) || (v.shownTime !== null && (typeof v.shownTime !== 'number' || !Number.isSafeInteger(v.shownTime) || v.shownTime < 0))) fail('held-entry')
    let aliases: string[] | undefined
    if (v.aliases !== undefined) {
      if (!Array.isArray(v.aliases) || v.aliases.length === 0 || v.aliases.some((a, i) => typeof a !== 'string' || !ID.test(a) || a === v.id || (i > 0 && a <= (v.aliases as string[])[i - 1]!))) fail('held-aliases')
      aliases = v.aliases as string[]
      for (const a of aliases) aliasOf.add(a)
    }
    out.set(v.id as string, aliases === undefined ? { shownTime: v.shownTime as number | null } : { shownTime: v.shownTime as number | null, aliases })
  }
  // An id both held and another fact's alias names one fact twice
  for (const a of aliasOf) if (out.has(a)) fail('held-alias-conflict')
  if (aliasOf.size !== [...out.values()].reduce((n, h) => n + (h.aliases?.length ?? 0), 0)) fail('held-alias-conflict')
  if (prollyTreeRoot([...out].map(([id, h]) => heldEntry(id, h)), { domain: HELD_DOMAIN }) !== parseCasRef(root)) fail('held-root')
  return out
}

// ── The reference decision (anchor-quorum, authored-order) ──

/** The binding the reference recognizes: the domain's settlement as an `anchor-quorum` verifier. */
export function anchorQuorumBinding(policy: ResolvedSettlement): unknown {
  return { verifier: 'anchor-quorum', policy: { roles: [...policy.roles], keys: [...policy.keys], quorum: policy.quorum, slackMs: policy.slackMs, intervalMs: policy.intervalMs, maxFutureSkewMs: policy.maxFutureSkewMs } }
}

interface DecisionInput {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly policy: ResolvedSettlement
  readonly authorityFacts: readonly SignedFact[]
  readonly held: ReadonlyMap<string, FinalityHeldFact>
  readonly evidence: readonly AnchorStatement[]
  /** The authority domain's cut (application domains): bounds this cut and the signer sets. */
  readonly ceiling: number | null
  /** Held facts the guest limits exclude: out of every proposal, their listings block nothing, refused. */
  readonly excluded?: ReadonlySet<string>
}

interface Decision {
  readonly accepted: Set<string>
  readonly refused: Set<string>
  readonly finalThroughMs: number | null
  readonly book: AnchorBook
}

function decide(input: DecisionInput): Decision {
  const { policy } = input
  const authority = input.domain === AUTHORITY_DOMAIN
  const book = new AnchorBook(input.genesis.logId, input.domain)
  const accepted = new Set<string>(), refused = new Set<string>()
  let finalThroughMs: number | null = null
  const view = new LogAuthorityView(input.genesis)
  view.ingest(input.authorityFacts)
  const excluded = input.excluded ?? new Set<string>()
  const all: HeldFact[] = [...input.held].map(([id, h]) => ({ id, aliases: [id, ...(h.aliases ?? [])], t: h.shownTime ?? 0 }))
  // As the runtime's proposal: an excluded fact is decided elsewhere (its aliases' listings block nothing)
  const facts = all.filter(f => !excluded.has(f.id))
  // The authority is final through the genesis from the start (as the session's #decideRaw)
  const ceiling = Math.max(input.ceiling ?? Number.NEGATIVE_INFINITY, input.genesis.createdAtMs - 1)
  const decidedElsewhere = new Set(all.filter(f => excluded.has(f.id)).flatMap(f => f.aliases))
  for (const statement of input.evidence) {
    if (statement.logId !== input.genesis.logId || statement.domain !== input.domain || !verifyAnchorStatement(statement)) fail('evidence-statement')
    book.add(statement, true)
    // The proposal: every held fact not yet decided; a decided fact keeps its decision, but stays
    // held (its listings must not block the cut as an unheld fact's would). The authority domain
    // decides to a fixpoint (a refused fact leaves the fold).
    for (let round = 0; round < 8; round++) {
      const result = decideDomain({
        book, policy, facts, segments: view.signerSegments(policy.roles, policy.keys), decidedElsewhere, genesisMs: input.genesis.createdAtMs,
        signersKnownThrough: authority || policy.roles.length === 0 ? Number.POSITIVE_INFINITY : ceiling,
        ...(authority ? { selfDetermined: policy.roles.length > 0 } : { ceiling }),
      })
      let newlyRefused = false
      for (const [id, d] of result.decisions) {
        if (accepted.has(id) || refused.has(id)) continue
        if (d === 'accepted') accepted.add(id)
        else if (d === 'refused') { refused.add(id); newlyRefused = true }
      }
      if (result.finalThroughMs !== null && (finalThroughMs === null || result.finalThroughMs > finalThroughMs)) finalThroughMs = result.finalThroughMs
      if (!authority || !newlyRefused || !view.exclude(new Set(refused))) break
    }
  }
  // The session reports a fact past a guest limit as refused (`quota`)
  for (const id of excluded) if (!accepted.has(id)) refused.add(id)
  return { accepted, refused, finalThroughMs, book }
}

/** SHA-256 of `u32le n ‖ the sorted distinct 32-byte ids` (hex): the commitment to a set of fact ids. */
export function finalityExclusionCommitment(ids: Iterable<string>): string {
  const sorted = [...new Set(ids)].sort()
  const n = new Uint8Array(4)
  new DataView(n.buffer).setUint32(0, sorted.length, true)
  return bytesToHex(sha256Sync(concatBytes(n, ...sorted.map(hexToBytes))))
}

/**
 * Whether the guest limits apply to `input.domain`, as the session decides it (#guestQuotaActive): a
 * public domain of a log that takes guest writes now or ever did. A log with more than one public
 * domain counts guests across them all, which one domain's certificate cannot show yet.
 */
function quotaApplies(input: Pick<DecisionInput, 'genesis' | 'domain' | 'authorityFacts' | 'held'>): boolean {
  const spec = input.genesis.domains.find(d => d.domain === input.domain)
  if (spec === undefined || domainLabel(spec) !== 'public') return false
  const view = new LogAuthorityView(input.genesis)
  view.ingest(input.authorityFacts)
  if (!opensGuestWrites(view.latest().registers) && !view.everTookGuests()) return false
  if (input.genesis.domains.filter(d => domainLabel(d) === 'public').length > 1) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:quota-domains')
  return true
}

/**
 * The held facts the guest limits exclude, counted as the session counts them (log-session.ts
 * `#decidePublic`, from the verifier's own decisions): over the held guest facts not withdrawn; when
 * any is past a limit, again without the facts the verifier refuses deciding with nothing excluded
 * (a fact its verifier refused counts toward nothing).
 */
function quotaExclusions(input: Omit<DecisionInput, 'excluded'>, facts: readonly SignedFact[]): Set<string> {
  const view = new LogAuthorityView(input.genesis)
  view.ingest(input.authorityFacts)
  const genesis = authorityGenesisOf(input.genesis)
  const items: GuestQuotaItem[] = []
  for (const fact of facts) {
    const id = computeFactId(fact), t = fact.authorTime ?? 0
    if (view.withdrawn(id, Number.MAX_SAFE_INTEGER)) continue
    const item = guestQuotaItem(id, fact, genesis, view.registersAt(t))
    if (item !== null) items.push(item)
  }
  if (guestQuotaExcluded(items).size === 0) return new Set()
  const trial = decide(input)
  return guestQuotaExcluded(items.filter(i => !trial.refused.has(i.id)))
}

/** The reference verifier state: each signer's chain tip, the decided roots and the cut. Provisional until the pinned verifier defines its state. */
function stateRoot(book: AnchorBook, accepted: string, refused: string, finalThroughMs: number): string {
  const tips = book.signers().sort().map(s => { const t = book.tip(s)!; return [s, t.seq, t.hash] })
  return casRef(computeCasHash(encodeKernelCbor({ format: STATE_FORMAT, tips, accepted, refused, finalThroughMs })))
}

async function readGenesis(cas: ContentAddressedStore, r: string): Promise<DomainLogGenesis> {
  const n = await node(cas, r, 'genesis')
  const genesis = decodeKernelCbor(n.bytes) as DomainLogGenesis
  if (genesis === null || typeof genesis !== 'object' || genesisLogId(genesis as unknown as Record<string, unknown>) !== genesis.logId) fail('genesis')
  return genesis
}

async function readFacts(cas: ContentAddressedStore, refs: readonly string[], why = 'authority-fact'): Promise<SignedFact[]> {
  const out: SignedFact[] = []
  for (const r of new Set(refs)) {
    const fact = decodeSignedFact((await node(cas, r, why)).bytes)
    if (!verifySignedFact(fact)) fail(why === 'authority-fact' ? 'authority-signature' : `${why}-signature`)
    out.push(fact)
  }
  return out
}

async function readEvidence(cas: ContentAddressedStore, refs: readonly string[]): Promise<AnchorStatement[]> {
  const out: AnchorStatement[] = []
  for (const r of refs) out.push(decodeKernelCbor((await node(cas, r, 'evidence')).bytes) as AnchorStatement)
  return out
}

type NestedVerdict = FinalityVerdict & { readonly domain: string; readonly genesis: string }
const verified = new WeakMap<ContentAddressedStore, Map<string, Promise<NestedVerdict>>>()

/**
 * Verify a certificate with nothing but `cas`: replay its evidence through the domain's verifier
 * from its held facts, check the decision equals the decided sets, the cut is reached, the end state
 * matches, and (for an application domain) the authority certificate, recursively.
 */
export async function verifyFinalityCertificate(raw: FinalityCertificate, cas: ContentAddressedStore): Promise<FinalityVerdict> {
  const c = validateFinalityCertificate(raw)
  if (c.cut.lane !== 'authored-order') throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:settled-sequence')
  if (c.start !== null) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:start')
  const genesis = await readGenesis(cas, c.genesis)
  if (c.domain !== AUTHORITY_DOMAIN && !genesis.domains.some(d => d.domain === c.domain)) fail('domain')
  let ceiling: number | null = null
  if (c.authority !== null) {
    const nested = await verifyNested(cas, c.authority)
    const bound = nested.cut
    if (nested.domain !== AUTHORITY_DOMAIN || nested.genesis !== c.genesis || bound.lane !== 'authored-order') return fail('authority')
    ceiling = bound.finalThroughMs
    if (c.cut.finalThroughMs > ceiling) fail('cut-beyond-authority')
  }
  const policy = finalityOf(genesisRegistersOf(genesis), c.domain)
  if (policy === null) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:binding')
  // The reference recognizes one segment (bindings do not rotate yet), bound as the genesis states
  if (c.segments.length !== 1 || bytesToHex(encodeKernelCbor(c.segments[0]!.binding)) !== bytesToHex(encodeKernelCbor(anchorQuorumBinding(policy)))) fail('binding')
  const held = await readHeldFacts(cas, c.held)
  // The signer context: exactly the authority facts the authority certificate accepted (for the
  // authority domain, exactly its held facts), so none can be left out to change a signer set
  const authorityFacts = await readFacts(cas, c.segments[0]!.authority)
  const fixed = new Set(authorityFacts.map(computeFactId))
  const expected = c.authority === null ? [...held.keys()] : (await verifyNested(cas, c.authority)).decided.accepted
  if (fixed.size !== expected.length || expected.some(id => !fixed.has(id))) fail('segment-authority')
  const base = { genesis, domain: c.domain, policy, authorityFacts, held, evidence: await readEvidence(cas, c.evidence), ceiling }
  let excluded: Set<string> | undefined
  if (quotaApplies(base) !== (c.quota !== null)) fail('quota')
  if (c.quota !== null) {
    // Every held fact itself, at the time the held map shows, so none can be left out of a count
    const facts = await readFacts(cas, c.quota.facts, 'quota-fact')
    if (facts.length !== held.size || facts.some(f => held.get(computeFactId(f))?.shownTime !== (f.authorTime ?? null))) fail('quota-facts')
    excluded = quotaExclusions(base, facts)
    if (finalityExclusionCommitment(excluded) !== c.quota.excluded) fail('quota-mismatch')
  }
  const decision = decide({ ...base, ...(excluded !== undefined ? { excluded } : {}) })
  const [accepted, refused] = await Promise.all([readDecidedSet(cas, c.decided.accepted), readDecidedSet(cas, c.decided.refused)])
  if (accepted.length !== c.decided.count.accepted || refused.length !== c.decided.count.refused) fail('decided-count')
  const same = (a: readonly string[], b: ReadonlySet<string>) => a.length === b.size && a.every(id => b.has(id))
  if (!same(accepted, decision.accepted) || !same(refused, decision.refused)) fail('decided-mismatch')
  if (decision.finalThroughMs === null || decision.finalThroughMs < c.cut.finalThroughMs) fail('cut-not-reached')
  if (stateRoot(decision.book, c.decided.accepted, c.decided.refused, c.cut.finalThroughMs) !== c.end.verifierStateRoot) fail('end-state')
  return { cut: c.cut, decided: { accepted, refused }, end: c.end }
}

function verifyNested(cas: ContentAddressedStore, r: string) {
  let byRef = verified.get(cas)
  if (byRef === undefined) verified.set(cas, byRef = new Map<string, Promise<NestedVerdict>>())
  let v = byRef.get(r)
  if (v === undefined) {
    v = readFinalityCertificate(cas, r).then(async c => ({ ...await verifyFinalityCertificate(c, cas), domain: c.domain, genesis: c.genesis }))
    byRef.set(r, v)
    v.catch(() => byRef.delete(r))
  }
  return v
}

/**
 * Make a certificate (the producer's side, until the ledger runtime makes them): decide the domain
 * from the held facts and evidence with the reference verifier, store every node in `cas` and
 * return the certificate and its ref. `authority` is the authority domain's certificate ref for an
 * application domain.
 */
export async function createFinalityCertificate(cas: ContentAddressedStore, input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly authority: string | null
  readonly authorityFacts: readonly SignedFact[]
  readonly held: ReadonlyMap<string, FinalityHeldFact>
  readonly evidence: readonly AnchorStatement[]
  /** The held facts themselves: required when the guest limits apply to the domain. */
  readonly facts?: readonly SignedFact[]
}): Promise<{ readonly certificate: FinalityCertificate; readonly ref: string }> {
  const policy = finalityOf(genesisRegistersOf(input.genesis), input.domain)
  if (policy === null) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:binding')
  let ceiling: number | null = null
  if (input.authority !== null) {
    const nested = await verifyNested(cas, input.authority)
    if (nested.cut.lane !== 'authored-order') throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:settled-sequence')
    ceiling = nested.cut.finalThroughMs
  }
  const base = { genesis: input.genesis, domain: input.domain, authorityFacts: input.authorityFacts, held: input.held, evidence: input.evidence, policy, ceiling }
  let quota: FinalityCertificate['quota'] = null, excluded: Set<string> | undefined
  if (quotaApplies(base)) {
    const facts = input.facts ?? []
    if (facts.length !== input.held.size || facts.some(f => !input.held.has(computeFactId(f)))) throw new Error('FINALITY_CERTIFICATE_QUOTA_FACTS')
    excluded = quotaExclusions(base, facts)
    const refs = await Promise.all(facts.map(async f => casRef(await cas.put(encodeSignedFact(f), [], 'public'))))
    quota = { facts: [...new Set(refs)].sort(), excluded: finalityExclusionCommitment(excluded) }
  }
  const decision = decide({ ...base, ...(excluded !== undefined ? { excluded } : {}) })
  if (decision.finalThroughMs === null) throw new Error('FINALITY_CERTIFICATE_NOTHING_FINAL')
  const genesis = casRef(await cas.put(encodeKernelCbor(input.genesis), [], 'public'))
  const authorityRefs = await Promise.all(input.authorityFacts.map(async f => casRef(await cas.put(encodeSignedFact(f), [], 'public'))))
  const evidence = await Promise.all(input.evidence.map(async s => casRef(await cas.put(encodeKernelCbor(s), [], 'public'))))
  const [accepted, refused, held] = await Promise.all([putDecidedSet(cas, decision.accepted), putDecidedSet(cas, decision.refused), putHeldFacts(cas, input.held)])
  const certificate = validateFinalityCertificate({
    format: FINALITY_CERTIFICATE_FORMAT, genesis, domain: input.domain, authority: input.authority,
    cut: { lane: 'authored-order', finalThroughMs: decision.finalThroughMs },
    segments: [{ from: null, binding: anchorQuorumBinding(policy), authority: [...new Set(authorityRefs)].sort() }],
    evidence, held, start: null,
    decided: { accepted, refused, count: { accepted: decision.accepted.size, refused: decision.refused.size } },
    end: { verifierStateRoot: stateRoot(decision.book, accepted, refused, decision.finalThroughMs) },
    quota,
  })
  return { certificate, ref: await putFinalityCertificate(cas, certificate) }
}

/**
 * Certify `domain` from what one replica holds: the authority domain's certificate first, then the
 * domain's, each from the replica's held facts and anchor statements (taken in signer-clock order).
 * Returns the domain certificate's ref and the ids it accepted.
 */
export async function certifyDomain(cas: ContentAddressedStore, input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly authorityFacts: readonly SignedFact[]
  readonly facts: readonly SignedFact[]
  readonly authorityStatements: readonly AnchorStatement[]
  readonly statements: readonly AnchorStatement[]
}): Promise<{ readonly ref: string; readonly certificate: FinalityCertificate; readonly accepted: ReadonlySet<string> }> {
  const held = (facts: readonly SignedFact[]) => new Map(facts.map(f => [computeFactId(f), { shownTime: f.authorTime ?? null }]))
  const ordered = (statements: readonly AnchorStatement[]) => [...statements].sort((a, b) => a.atMs - b.atMs || a.seq - b.seq || (a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : 0))
  const authority = await createFinalityCertificate(cas, {
    genesis: input.genesis, domain: AUTHORITY_DOMAIN, authority: null, authorityFacts: input.authorityFacts, held: held(input.authorityFacts), evidence: ordered(input.authorityStatements),
  })
  const authorityAccepted = new Set(await readDecidedSet(cas, authority.certificate.decided.accepted))
  if (input.domain === AUTHORITY_DOMAIN) return { ...authority, accepted: authorityAccepted }
  // The signer context is the authority facts the authority certificate accepted, not every one held
  const domain = await createFinalityCertificate(cas, {
    genesis: input.genesis, domain: input.domain, authority: authority.ref, authorityFacts: input.authorityFacts.filter(f => authorityAccepted.has(computeFactId(f))),
    held: held(input.facts), evidence: ordered(input.statements), facts: input.facts,
  })
  return { ...domain, accepted: new Set(await readDecidedSet(cas, domain.certificate.decided.accepted)) }
}
