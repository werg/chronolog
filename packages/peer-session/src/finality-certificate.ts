/**
 * The offline finality certificate (`chronolog-finality-certificate/v3`, SOVEREIGN_DOMAINS.md §8 as
 * agreed with the ledger runtime). It shows that a domain of a
 * log is final through a cut, and which facts the domain's verifier accepted and refused through it,
 * with nothing but CAS content:
 * - the genesis, and for an application domain the authority domain's own certificate (`authority`),
 *   whose cut bounds this one and whose accepted facts fix the signer sets;
 * - per binding segment, the binding and the authority facts that fix it;
 * - the evidence items in the order they were fed to the verifier (the votes, opened: `OpenedEntry`), the keys of all who signed, each once, and every held fact the decision
 *   ranges over (a prolly map: id -> shown time and aliases);
 * - the decided accepted and refused ids (prolly sets: their roots are the commitments), and the
 *   verifier state after the last item, so certificates chain;
 * - for a public domain of a log that takes guest writes, every held fact itself (`quota.facts`), the
 *   held facts and evidence of every other public domain (`quota.peers`: the limits count a guest
 *   across them all), the shared cut they reach with nothing excluded (`quota.window`) and a
 *   commitment to the facts the limits exclude for good, those at or before that cut
 *   (`quota.excluded`): the verifier counts them again (log-guest-quota.ts) and never takes the set
 *   or the cut from the certificate. A guest fact past the shared cut stays undecided, as in the
 *   session (log-session.ts `#decidePublic`, specs/tla/GuestQuotaCuts.tla `CommittedInCut`).
 *
 * Proposal rule: before each evidence item, the proposal is every held fact not yet decided. A
 * decision is kept once made, and the cut only rises.
 *
 * The codec and validator here are the one codec producers and consumers share. The verification is
 * the reference for the `anchor-quorum` binding and the `authored-order` lane; when the pinned wasm
 * verifiers land, they replace its internals and this version stays only as a test oracle.
 *
 * `segments` are the domain's bindings through the cut, one a `domain_finality` rotation, and follow
 * from the accepted authority facts (all named by the first segment): a reader who holds only the
 * genesis learns each new signer set from facts the signers before it accepted. For the authority
 * domain itself that chain is all there is: once a certificate holds the rotation, the replaced
 * signers decide nothing past it, but a quorum of them that hides it (signing a second chain of
 * votes without it) can still certify a history where it never happened. Only another vote or
 * certificate of the log shows that.
 *
 * On the `settled-sequence` lane the evidence is the batches' certificates, by height, and the
 * pinned sequence verifier judges them over the held facts: the cut is the height, digest and times
 * of the last one, and the order the facts settled in follows from them (`FinalityVerdict.order`).
 * Each height must be certified by the members in force after the
 * batches below it, so a new committee stands only on what the one before it certified. A domain that
 * changed lanes is not covered (`FINALITY_CERTIFICATE_UNSUPPORTED:lane`).
 */
import { bytesToHex, concatBytes, hexToBytes, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type ClosingSpan } from '@chronolog/kernel'
import { decodeWholeEntry, encodeWholeEntry, type WholeEntry } from './entry-log.js'
import { buildProllyTree, prollyTreeRoot, rangeProllyEntries, type ProllyEntry } from '@chronolog/prolly'
import { casRef, computeCasHash, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, factsNamedIn, prepareAuthorityHooks, opensGuestWrites } from './datalog-authority.js'
import { domainLabel, GENESIS_POSITION, hasOrder } from './domain-records.js'
import { registryAt } from './datalog-authority.js'
import { laneSegments, SessionLanes } from './log-session-lane.js'
import { isSequencePolicy, type SequenceCertificate, type SequenceChain } from './settled-sequence.js'
import { guestQuotaExcluded, guestQuotaItem, type GuestQuotaItem } from './log-guest-quota.js'
import { ANCHOR_QUORUM_PROGRAM_REF } from './finality-anchor-quorum.js'
import { type KeyOf, keyInNode, keysBeside, putKeys, wholeKeys } from './log-keys.js'
import { entryHolds, readOpened, signersOf, votesDomain, type OpenedEntry } from './entry-log.js'
import { resolveSettlement, stretchesOf, type HeldFact, type ResolvedSettlement } from './log-anchors.js'
import { byFact, copiesOf } from './log-session-finality.js'
import { agreeingOf, VoteBook, voteOf, type Vote } from './vote-book.js'
import { decideVotes } from './vote-decision.js'
import type { AgreeingVote } from './vote-agreements.js'
import { Closings } from './vote-closings.js'
import { LogAuthorityView } from './log-authority-view.js'
import { authorityGenesisOf, genesisRecordOf } from './log-session-genesis.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { genesisBytes, readGenesis } from './genesis-parts.js'

/** v3: entries and votes, with their signers' keys once beside them. `quota` carries the other public domains (`peers`) and the shared cut (`window`), and commits only exclusions at or before it. */
export const FINALITY_CERTIFICATE_FORMAT = 'chronolog-finality-certificate/v3'
const DECIDED_DOMAIN = 'chronolog/finality/decided/v1'
const HELD_DOMAIN = 'chronolog/finality/held/v1'
const STATE_FORMAT = 'chronolog/finality/anchor-quorum-state/v1'
const SEQUENCE_STATE_FORMAT = 'chronolog/finality/sequence-state/v1'
const MAX_SEGMENTS = 1024
const MAX_SEGMENT_FACTS = 65_536
const MAX_EVIDENCE = 65_536
const MAX_IDS = 1 << 20
const MAX_NODE_BYTES = 8 * 1024 * 1024

export type FinalityCut =
  | { readonly lane: 'authored-order'; readonly finalThroughMs: number }
  /** The last settled batch: its height, digest, time and authority cut. */
  | { readonly lane: 'settled-sequence'; readonly height: number; readonly head: string; readonly atMs: number; readonly authorityMs: number }

export interface FinalitySegment {
  /** The first position the binding holds for (`null`: from the genesis). */
  readonly from: number | null
  /** The verifier binding, as canonical CBOR value: what the segment's authority facts fix. */
  readonly binding: unknown
  /** The authority facts that fix the binding and the signer context, by CAS ref (on the `settled-sequence` lane the first segment names them for all). */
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
  /** The whole keys of those who signed the entries and votes named here, one node each (`putKeys`). */
  readonly keys: readonly string[]
  /** Prolly map of every held fact the decision ranges over. */
  readonly held: string
  readonly start: null | { readonly checkpoint: string; readonly verifierStateRoot: string }
  readonly decided: { readonly accepted: string; readonly refused: string; readonly count: { readonly accepted: number; readonly refused: number } }
  readonly end: { readonly verifierStateRoot: string }
  /**
   * The guest limits (null: the domain is not public, or the log takes no guest writes at any held
   * fact's time): every held fact by CAS ref; `peers`, every other public domain of the genesis
   * (sorted by name) with its held facts, their map and its evidence in feed order; `window`, the
   * least cut the public domains with a verifier reach deciding with nothing excluded; and
   * `excluded`, `finalityExclusionCommitment` of this domain's facts the limits exclude at or before
   * `window`. The verifier derives the window and the set itself; any other value refuses.
   */
  readonly quota: null | {
    readonly facts: readonly string[]
    readonly excluded: string
    readonly window: number
    readonly peers: readonly FinalityQuotaPeer[]
  }
}

/** Another public domain, as a certificate's guest count needs it. */
export interface FinalityQuotaPeer {
  readonly domain: string
  /** Prolly map of its held facts (as `FinalityCertificate.held`). */
  readonly held: string
  /** Its evidence items, in feed order. */
  readonly evidence: readonly string[]
  /** Every held fact itself, by CAS ref. */
  readonly facts: readonly string[]
}

/** A held fact's value: the author time it shows (null: hidden) and its other ids, sorted. */
export interface FinalityHeldFact { readonly shownTime: number | null; readonly aliases?: readonly string[] }

export interface FinalityVerdict {
  readonly cut: FinalityCut
  readonly decided: { readonly accepted: readonly string[]; readonly refused: readonly string[] }
  readonly end: { readonly verifierStateRoot: string }
  /** On the `settled-sequence` lane: the accepted facts in the order they settled. */
  readonly order?: readonly string[]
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
const domainName = (v: unknown, why: string): string => typeof v === 'string' && v.length > 0 && v.length <= 256 ? v : fail(why)

/** The canonical form of a certificate; anything else (an extra field, a bad ref, an unknown lane) throws `FINALITY_CERTIFICATE_INVALID:<why>`. */
export function validateFinalityCertificate(raw: unknown): FinalityCertificate {
  const c = record(raw, 'shape')
  exact(c, ['format', 'genesis', 'domain', 'authority', 'cut', 'segments', 'evidence', 'keys', 'held', 'start', 'decided', 'end', 'quota'], 'shape')
  if (c.format !== FINALITY_CERTIFICATE_FORMAT) fail('format')
  const domain = domainName(c.domain, 'domain')
  const authority = c.authority === null ? null : ref(c.authority, 'authority')
  if ((authority === null) !== (domain === AUTHORITY_DOMAIN)) fail('authority')
  const cutRaw = record(c.cut, 'cut')
  let cut: FinalityCut
  if (cutRaw.lane === 'authored-order') {
    exact(cutRaw, ['lane', 'finalThroughMs'], 'cut')
    cut = { lane: 'authored-order', finalThroughMs: position(cutRaw.finalThroughMs, 'cut') }
  } else if (cutRaw.lane === 'settled-sequence') {
    exact(cutRaw, ['lane', 'height', 'head', 'atMs', 'authorityMs'], 'cut')
    if (typeof cutRaw.head !== 'string' || !ID.test(cutRaw.head) || !Number.isSafeInteger(cutRaw.height) || (cutRaw.height as number) < 1) fail('cut')
    cut = { lane: 'settled-sequence', height: cutRaw.height as number, head: cutRaw.head as string, atMs: position(cutRaw.atMs, 'cut'), authorityMs: position(cutRaw.authorityMs, 'cut') }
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
  let peers: FinalityQuotaPeer[] = []
  if (quotaRaw !== null) {
    exact(quotaRaw, ['facts', 'excluded', 'window', 'peers'], 'quota')
    if (typeof quotaRaw.excluded !== 'string' || !ID.test(quotaRaw.excluded)) fail('quota')
    if (!Array.isArray(quotaRaw.peers) || quotaRaw.peers.length > MAX_SEGMENTS) fail('quota-peers')
    peers = (quotaRaw.peers as unknown[]).map((raw, i, all): FinalityQuotaPeer => {
      const p = record(raw, 'quota-peers')
      exact(p, ['domain', 'held', 'evidence', 'facts'], 'quota-peers')
      const name = domainName(p.domain, 'quota-peers')
      // Sorted by name, each once, never the certificate's own domain
      if (name === domain || (i > 0 && name <= (record(all[i - 1], 'quota-peers').domain as string))) fail('quota-peers')
      return { domain: name, held: ref(p.held, 'quota-peers'), evidence: refList(p.evidence, MAX_EVIDENCE, 'quota-peers'), facts: refList(p.facts, MAX_SEGMENT_FACTS, 'quota-peers') }
    })
  }
  return {
    format: FINALITY_CERTIFICATE_FORMAT, genesis: ref(c.genesis, 'genesis'), domain, authority, cut, segments,
    evidence: refList(c.evidence, MAX_EVIDENCE, 'evidence'),
    keys: refList(c.keys, MAX_EVIDENCE, 'keys'),
    held: ref(c.held, 'held'),
    start: startRaw === null ? null : { checkpoint: ref(startRaw.checkpoint, 'start'), verifierStateRoot: ref(startRaw.verifierStateRoot, 'start') },
    decided: { accepted: ref(decided.accepted, 'decided'), refused: ref(decided.refused, 'decided'), count: { accepted: count(counts.accepted, 'decided'), refused: count(counts.refused, 'decided') } },
    end: { verifierStateRoot: ref(end.verifierStateRoot, 'end') },
    quota: quotaRaw === null ? null : { facts: refList(quotaRaw.facts, MAX_SEGMENT_FACTS, 'quota-facts'), excluded: quotaRaw.excluded as string, window: position(quotaRaw.window, 'quota-window'), peers },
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
  const refs = [c.genesis, c.held, c.decided.accepted, c.decided.refused, ...c.evidence, ...c.keys, ...c.segments.flatMap(s => s.authority), ...c.quota?.facts ?? [],
    ...(c.quota?.peers ?? []).flatMap(p => [p.held, ...p.evidence, ...p.facts])]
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

/**
 * The binding the reference recognizes: the domain's settlement as an `anchor-quorum` verifier (keys
 * weighing more than 1 as `{ key, weight }`, the role holders' weight), with the equivocating weight it tolerates as declared
 * (none declared counts as 0): what accepts and what refuses depends on it, so policies that differ only
 * there bind differently.
 */
export function anchorQuorumBinding(policy: ResolvedSettlement): unknown {
  const keys = policy.keys.map(key => { const weight = policy.weights.get(key) ?? 1; return weight === 1 ? key : { key, weight } })
  return { verifier: 'anchor-quorum', policy: { roles: [...policy.roles], roleWeight: policy.roleWeight, keys, quorum: policy.quorum, equivocators: policy.equivocators ?? 0, slackMs: policy.slackMs, intervalMs: policy.intervalMs, maxFutureSkewMs: policy.maxFutureSkewMs } }
}

interface DecisionInput {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly authorityFacts: readonly WholeEntry[]
  readonly held: ReadonlyMap<string, FinalityHeldFact>
  readonly evidence: readonly OpenedEntry[]
  /** The keys of who signed the evidence. */
  readonly keyOf: KeyOf
  /** The authority domain's cut (application domains): bounds this cut and the signer sets. */
  readonly ceiling: number | null
  /** Held facts the guest limits exclude: out of every proposal, their listings block nothing, refused. */
  readonly excluded?: ReadonlySet<string>
}

interface Decision {
  readonly accepted: Set<string>
  readonly refused: Set<string>
  readonly finalThroughMs: number | null
  readonly book: VoteBook
  /** The bindings that decided it, oldest first. */
  readonly bindings: readonly AnchorSegment[]
}

interface AnchorSegment { readonly from: number; readonly policy: ResolvedSettlement }

/**
 * The bindings `view` states for an authored-order domain, oldest first, one a rotation. Behind
 * `ceiling` alone: a later rotation is not final yet. null: a domain with no verifier.
 */
function anchorSegments(genesis: DomainLogGenesis, view: LogAuthorityView, domain: string, ceiling: number | null): readonly AnchorSegment[] | null {
  const { registers } = view.latest()
  if (startsSequenced(genesis, domain) || hasOrder(registers.domainFinality.get(domain))) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:lane')
  const bindings = (registers.domainFinality.get(domain) ?? []).filter((b, i) => i === 0 || ceiling === null || b.from - 1 <= ceiling)
  const policies = bindings.map(b => resolveSettlement(b.verifier.policy))
  if (policies.every(p => p === null)) return null
  return bindings.map((b, i) => {
    const policy = policies[i]
    if (policy === null || policy === undefined) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:binding')
    // The name as it resolves where the segment starts, as in the session
    const program = registryAt(registers, b.verifier.verifier, Math.max(b.from, GENESIS_POSITION))?.ref
    if (program !== ANCHOR_QUORUM_PROGRAM_REF) throw new Error(`FINALITY_CERTIFICATE_UNSUPPORTED:program ${program ?? b.verifier.verifier}`)
    return { from: i === 0 ? Number.NEGATIVE_INFINITY : b.from, policy }
  })
}

/** What one binding decided so far of the copies of facts dated in its segment. */
interface SegmentDecision { readonly accepted: Set<string>; readonly refused: Set<string>; cut: number | null }

/** Votes whose signatures were found right: the guest limits replay the same ones several times. */
const CHECKED = new WeakMap<OpenedEntry, HeldVote>()
interface HeldVote { readonly vote: Vote; readonly agreeing: AgreeingVote | null }

/** An evidence item as a vote on `domain`; null for one of somebody who never was a voter there, which counts for nothing. */
function voteIn(item: OpenedEntry, logId: string, domain: string, voters: ReadonlySet<PrincipalId>, keyOf: KeyOf): HeldVote | null {
  const known = CHECKED.get(item)
  if (known !== undefined) return known
  let held: HeldVote
  try {
    const opened = readOpened(logId, votesDomain(domain), item)
    if (!voters.has(bytesToHex(opened.entry.head.by) as PrincipalId)) return null
    const entry = { id: opened.id, head: opened.entry.head, parts: opened.entry.parts }, vote = entryHolds(opened, keyOf) ? voteOf(entry) : null
    if (vote === null) return fail('evidence-vote')
    held = { vote, agreeing: agreeingOf(entry) }
  } catch { return fail('evidence-vote') }
  CHECKED.set(item, held)
  return held
}

/** The cut of `bindings`: a later segment's counts once every earlier one is final through its end. */
function reachedThrough(bindings: readonly AnchorSegment[], segmentOf: (b: AnchorSegment) => SegmentDecision): { readonly finalThroughMs: number | null; readonly reached: readonly AnchorSegment[] } {
  let finalThroughMs: number | null = null
  const reached: AnchorSegment[] = []
  for (const b of bindings) {
    if (reached.length > 0 && (finalThroughMs === null || finalThroughMs < b.from - 1)) break
    reached.push(b)
    const { cut } = segmentOf(b)
    if (cut !== null && (finalThroughMs === null || cut > finalThroughMs)) finalThroughMs = cut
  }
  return { finalThroughMs, reached }
}

/** The domain decided from the evidence, each binding over its own segment as the session does it; null: it has no verifier. */
function decide(input: DecisionInput): Decision | null {
  const authority = input.domain === AUTHORITY_DOMAIN
  const book = new VoteBook()
  const view = new LogAuthorityView(input.genesis)
  view.ingest(input.authorityFacts.map(f => f.said))
  // The authority is final through the genesis from the start (as the session's #decideRaw)
  const ceiling = Math.max(input.ceiling ?? Number.NEGATIVE_INFINITY, input.genesis.createdAtMs - 1)
  const excluded = input.excluded ?? new Set<string>()
  // What the log withdrew counts nowhere: neither accepted nor refused, and its listings block nothing
  const withdrawn = authority ? new Set<string>() : factsNamedIn(view.atTime(ceiling).registers.withdrawn, input.domain)
  const all: HeldFact[] = [...input.held].map(([id, h]) => ({ id, copies: h.aliases ?? [id], t: h.shownTime ?? 0 }))
  // As the runtime's proposal: an excluded fact is decided elsewhere (listings of its copies block nothing)
  const facts = all.filter(f => !excluded.has(f.id) && !withdrawn.has(f.id))
  const decidedElsewhere = new Set([...withdrawn, ...all.filter(f => excluded.has(f.id) || withdrawn.has(f.id)).flatMap(f => f.copies)])
  const decided = new Map<string, SegmentDecision>()
  const segmentOf = (b: AnchorSegment): SegmentDecision => {
    const key = `${b.from}\0${bytesToHex(encodeKernelCbor(anchorQuorumBinding(b.policy)))}`
    let d = decided.get(key)
    if (d === undefined) decided.set(key, d = { accepted: new Set(), refused: new Set(), cut: null })
    return d
  }
  /** The bindings in force. The authority domain decides its own rotations: one behind a cut already reached came late, and never starts. */
  const inForce = (): readonly AnchorSegment[] | null => {
    const stated = anchorSegments(input.genesis, view, input.domain, authority ? null : ceiling)
    if (!authority || stated === null) return stated
    const out: AnchorSegment[] = []
    for (const b of stated) {
      const cut = out.length === 0 ? null : segmentOf(out.at(-1)!).cut
      if (cut === null || cut < b.from) out.push(b)
    }
    return out
  }
  let bindings = inForce()
  if (bindings === null) return null
  const voters = new Set(anchorSegments(input.genesis, view, input.domain, authority ? null : ceiling)!.flatMap(({ policy, from }) => view.signerSegments(policy, from).flatMap(s => s.signers)))
  const refusedNow = (): Set<string> => new Set(bindings!.flatMap(b => [...segmentOf(b).refused]))
  const genesisMs = input.genesis.createdAtMs, closings = new Closings(), agreeing: AgreeingVote[] = [], timeOf = new Map(all.flatMap(f => f.copies.map(copy => [copy, f.t] as const)))
  const segmentsOf = (policy: ResolvedSettlement, from: number) => view.signerSegments(policy, from)
  /** The next closing that the votes show now. What it says of its span is decided. */
  const close = (): boolean => {
    if (!bindings!.some(b => (b.policy.equivocators ?? 0) > 0)) return false
    const next = closings.next({
      votes: book, stretches: stretchesOf(bindings!, segmentsOf, genesisMs), genesisMs, signersKnownThrough: authority ? Number.POSITIVE_INFINITY : ceiling,
      finalThroughMs: reachedThrough(bindings!, segmentOf).finalThroughMs, timeOf: copy => timeOf.get(copy), withdrawn: copy => withdrawn.has(copy),
      ...(authority ? {
        untilIf: (from: number, span: ClosingSpan, taken: readonly string[]) => {
          const before = view.excluded
          view.exclude(new Set([...before, ...facts.filter(f => f.t > span.afterMs && f.t <= span.throughMs && !taken.includes(f.id)).map(f => f.id)]))
          try { return stretchesOf(inForce()!, segmentsOf, genesisMs).find(s => s.from === from)?.untilMs ?? from - 1 } finally { view.exclude(before) }
        },
      } : {}),
    })
    if (next === null) return false
    const { closing: { span, in: taken } } = next, i = bindings!.findLastIndex(b => b.from <= span.throughMs), segment = segmentOf(bindings![i]!)
    for (const { copies, t } of facts) if (t > span.afterMs && t <= span.throughMs) for (const copy of copies) {
      segment.accepted.delete(copy)
      segment.refused.delete(copy)
      ;(taken.includes(copy) ? segment.accepted : segment.refused).add(copy)
      decidedElsewhere.add(copy)
    }
    segment.cut = Math.max(segment.cut ?? Number.NEGATIVE_INFINITY, span.throughMs)
    return true
  }
  for (const item of input.evidence) {
    const read = voteIn(item, input.genesis.logId, input.domain, voters, input.keyOf)
    if (read === null) continue
    book.add(read.vote)
    if (read.agreeing !== null) closings.read((agreeing.push(read.agreeing), agreeing))
    // The proposal: every held fact not yet decided; a decided fact keeps its decision, but stays
    // held (its listings must not block the cut as an unheld fact's would). The authority domain
    // decides to a fixpoint (a refused fact leaves the fold).
    do for (let round = 0; round < 8; round++) {
      for (const [i, { from, policy }] of bindings.entries()) {
        // Its own later segments wait until everything before them is final
        if (authority && i > 0 && (segmentOf(bindings[i - 1]!).cut ?? Number.NEGATIVE_INFINITY) < from - 1) break
        const segment = segmentOf(bindings[i]!)
        const until = i + 1 < bindings.length ? bindings[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
        const result = decideVotes({
          votes: book, policy, facts: copiesOf(facts.filter(f => f.t >= from && f.t <= until)),
          segments: view.signerSegments(policy, from), decidedElsewhere, genesisMs,
          signersKnownThrough: authority || policy.roles.length === 0 ? Number.POSITIVE_INFINITY : ceiling,
          ceiling: authority ? until : Math.min(ceiling, until),
          ...(authority ? { selfDetermined: policy.roles.length > 0 } : {}),
          // Listings before this segment belong to the one before it, and those a closing settled count no more
          ...(i > 0 || closings.throughMs >= from ? { floor: Math.max(from - 1, closings.throughMs) } : {}),
        })
        for (const [id, d] of result.decisions) {
          if (segment.accepted.has(id) || segment.refused.has(id)) continue
          if (d === 'accepted') segment.accepted.add(id)
          else if (d === 'refused') segment.refused.add(id)
        }
        if (result.finalThroughMs !== null && (segment.cut === null || result.finalThroughMs > segment.cut)) segment.cut = result.finalThroughMs
      }
      if (!authority || !view.exclude(refusedNow())) break
      bindings = inForce()!
    } while (close())
  }
  const { finalThroughMs, reached } = reachedThrough(bindings, segmentOf)
  const accepted = new Set<string>(), refused = new Set<string>(), none = new Map<string, never>()
  for (const [i, b] of bindings.entries()) {
    const d = segmentOf(b), until = i + 1 < bindings.length ? bindings[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
    const copies = new Map([...[...d.accepted].map(id => [id, 'accepted'] as const), ...[...d.refused].map(id => [id, 'refused'] as const)])
    const { decisions } = byFact(facts.filter(f => f.t >= b.from && f.t <= until), { decisions: copies.size === 0 ? none : copies, finalThroughMs, waitingOn: [] })
    for (const [id, said] of decisions) (said === 'accepted' ? accepted : refused).add(id)
  }
  // The session reports a fact past a guest limit as refused (`quota`)
  for (const id of excluded) if (!accepted.has(id)) refused.add(id)
  return { accepted, refused, finalThroughMs, book, bindings: reached }
}

const mustDecide = (input: DecisionInput): Decision => {
  const decision = decide(input)
  if (decision === null) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:binding')
  return decision
}

/** The segments a certificate states for `bindings`: the first names every authority fact. */
const anchorSegmentsStated = (bindings: readonly AnchorSegment[], authority: readonly string[]): FinalitySegment[] =>
  bindings.map((b, i) => ({ from: i === 0 ? null : b.from, binding: anchorQuorumBinding(b.policy), authority: i === 0 ? authority : [] }))

/** SHA-256 of `u32le n ‖ the sorted distinct 32-byte ids` (hex): the commitment to a set of fact ids. */
export function finalityExclusionCommitment(ids: Iterable<string>): string {
  const sorted = [...new Set(ids)].sort()
  const n = new Uint8Array(4)
  new DataView(n.buffer).setUint32(0, sorted.length, true)
  return bytesToHex(sha256Sync(concatBytes(n, ...sorted.map(hexToBytes))))
}

/**
 * Whether the guest limits apply to `input.domain`, as the session decides it (#guestQuotaActive): a
 * public domain of a log that takes guest writes now or ever did.
 */
function quotaApplies(input: Pick<DecisionInput, 'genesis' | 'domain' | 'authorityFacts'>): boolean {
  const spec = input.genesis.domains.find(d => d.domain === input.domain)
  if (spec === undefined || domainLabel(spec) !== 'public') return false
  const view = new LogAuthorityView(input.genesis)
  view.ingest(input.authorityFacts.map(f => f.said))
  return opensGuestWrites(view.latest().registers) || view.everTookGuests()
}

/** The other public domains of the genesis, sorted: the ones a certificate's guest count carries. */
function quotaPeerDomains(genesis: DomainLogGenesis, domain: string): string[] {
  // The limits do not count in a domain whose batches a verifier certifies (log-session.ts `#decidePublic`)
  return genesis.domains.filter(d => d.domain !== domain && domainLabel(d) === 'public' && !startsSequenced(genesis, d.domain)).map(d => d.domain).sort()
}

/** A public domain as the guest count decides it: its held facts, evidence and the facts themselves. */
interface QuotaDomain {
  readonly domain: string
  readonly held: ReadonlyMap<string, FinalityHeldFact>
  readonly evidence: readonly OpenedEntry[]
  readonly facts: readonly WholeEntry[]
}

interface QuotaOutcome {
  /** The least cut of the public domains with a verifier, deciding with nothing excluded (null: one has none). */
  readonly window: number | null
  /** This domain's facts the limits exclude for good: past a limit, at or before the window. */
  readonly excluded: Set<string>
  /** This domain decided with them excluded. */
  readonly decision: Decision
  /** The shared cut: the least the public domains reach deciding with the exclusions, capped at the window. */
  readonly cut: number | null
  /** This domain's guest facts the limits count, by time: undecided past the cut. */
  readonly counted: ReadonlyMap<string, number>
}

/**
 * The guest limits on `input.domain`, decided as the session decides every public domain together
 * (log-session.ts `#decidePublic`): each domain is decided with nothing excluded first (a trial),
 * the limits count the held guest facts of every public domain not withdrawn and not refused by
 * that trial; the shared cut of the trials is the window. Only the facts past a limit at or before
 * the window are excluded for good (there every timely fact of every domain is held and decided, so
 * no late fact can change the count); each domain is decided again with them excluded, and the
 * shared cut is the least those decisions reach, capped at the window.
 */
function quotaOutcome(input: Omit<DecisionInput, 'excluded'>, own: readonly WholeEntry[], peers: readonly QuotaDomain[]): QuotaOutcome {
  const view = new LogAuthorityView(input.genesis)
  view.ingest(input.authorityFacts.map(f => f.said))
  const genesis = authorityGenesisOf(input.genesis)
  const domains: QuotaDomain[] = [{ domain: input.domain, held: input.held, evidence: input.evidence, facts: own }, ...peers]
  const decideIn = (d: QuotaDomain, excluded: ReadonlySet<string> | null): Decision | null => decide({
    ...input, domain: d.domain, held: d.held, evidence: d.evidence,
    ...(excluded === null ? {} : { excluded: new Set([...excluded].filter(id => d.held.has(id))) }),
  })
  // One cut for them all; a domain with no verifier is never final and holds no one back
  const sharedCut = (decisions: readonly (Decision | null)[]): number | null => {
    let cut: number | null = Number.POSITIVE_INFINITY
    for (const r of decisions) if (r !== null) cut = cut === null || r.finalThroughMs === null ? null : Math.min(cut, r.finalThroughMs)
    return cut
  }
  const trials = domains.map(d => decideIn(d, null))
  const items: GuestQuotaItem[] = []
  domains.forEach((d, i) => {
    for (const { said: entry, entry: bytes } of d.facts) {
      const { id } = entry, t = entry.head.at!
      // A fact its verifier refused, or a withdrawn one, counts toward nothing
      if (trials[i]?.refused.has(id) === true || view.withdrawn(d.domain, id)) continue
      const item = guestQuotaItem(entry, bytes.length, genesis, view.registersAt(t))
      if (item !== null) items.push(item)
    }
  })
  const provisional = guestQuotaExcluded(items)
  const window = sharedCut(trials)
  const timeOf = new Map(items.map(i => [i.id, i.t]))
  // For good only at or before the window: the limits count in authored order, so there this is the count of the closed window alone
  const committed = new Set(window === null ? [] : [...provisional].filter(id => (timeOf.get(id) ?? Number.POSITIVE_INFINITY) <= window))
  const results = domains.map(d => decideIn(d, committed))
  const reached = sharedCut(results)
  const cut = reached === null || window === null ? null : Math.min(reached, window)
  const counted = new Map(items.filter(i => input.held.has(i.id)).map(i => [i.id, i.t]))
  return { window, excluded: new Set([...committed].filter(id => input.held.has(id))), decision: results[0]!, cut, counted }
}

/** `decision` as the session commits it: a counted guest fact past the shared cut is undecided, whatever the verifier decided. */
function committedDecision(outcome: QuotaOutcome): Decision {
  const { decision, cut, counted } = outcome
  const accepted = new Set([...decision.accepted].filter(id => { const t = counted.get(id); return t === undefined || (cut !== null && t <= cut) }))
  return { ...decision, accepted, finalThroughMs: cut }
}

/** The reference verifier state: each voter's last vote, the decided roots and the cut. Provisional until the pinned verifier defines its state. */
function stateRoot(book: VoteBook, accepted: string, refused: string, finalThroughMs: number): string {
  const tips = book.voters().sort().map(by => [by, book.tip(by)?.id ?? null])
  return casRef(computeCasHash(encodeKernelCbor({ format: STATE_FORMAT, tips, accepted, refused, finalThroughMs })))
}

// ── The `settled-sequence` lane ──

interface SequenceOutcome { readonly order: readonly string[]; readonly refused: ReadonlySet<string>; readonly chain: SequenceChain }

/** A lane domain's bindings as the accepted authority facts state them, oldest first. */
type LaneBindings = ReturnType<typeof laneSegments>[number]['bindings']

/** The registers `authorityFacts` lead to, and the bindings of `domain`, which must never have left the lane. */
function sequenceBindings(genesis: DomainLogGenesis, domain: string, authorityFacts: readonly WholeEntry[], ceiling: number) {
  const view = new LogAuthorityView(genesis)
  view.ingest(authorityFacts.map(f => f.said))
  const { registers } = view.latest()
  const segments = laneSegments(registers.domainFinality.get(domain) ?? [])
  if (segments.length !== 1 || segments[0]!.lane !== 'settled-sequence') throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:lane')
  // A rotation past the authority's cut is not final yet
  const bindings: LaneBindings = segments[0]!.bindings.filter((b, i) => i === 0 || b.from - 1 <= ceiling)
  return { registers, segments: [{ ...segments[0]!, bindings }], bindings }
}

/** Settle `certificates`, one a height from 1, over the held facts, each height by the binding in force there; every one must settle. */
async function decideSequence(genesis: DomainLogGenesis, domain: string, authority: ReturnType<typeof sequenceBindings>, held: ReadonlyMap<string, FinalityHeldFact>, certificates: readonly SequenceCertificate[], ceiling: number): Promise<SequenceOutcome> {
  const { registers, segments } = authority
  const lanes = new SessionLanes({ logId: genesis.logId, onReady: () => undefined, loadBody: async ref => { throw new Error(`FINALITY_CERTIFICATE_UNSUPPORTED:program ${ref}`) } })
  const resolve = (name: string, position: number) => registryAt(registers, name, Math.max(position, GENESIS_POSITION))
  const bindings = lanes.bindings(segments, resolve)
  for (const c of certificates) if (c.domain !== domain || await lanes.runtime.take(c, bindings) !== 'added') fail('evidence-certificate')
  const record = lanes.decide(domain, {
    segments, ceiling, resolve, genesisMs: genesis.createdAtMs, isVoid: () => false,
    held: [...held].map(([id, h]) => ({ id, aliases: [id, ...(h.aliases ?? [])], t: h.shownTime ?? 0 })),
    authored: () => null,
  })
  if (record.conflicts.length > 0 || record.chain.height !== certificates.length) fail('evidence-certificate')
  return { order: record.order, refused: new Set([...record.decisions].filter(([, d]) => d === 'refused').map(([id]) => id)), chain: record.chain }
}

/** The segments a certificate states for `bindings`: the first names every authority fact. */
const sequenceSegments = (bindings: LaneBindings, authority: readonly string[]): FinalitySegment[] =>
  bindings.map((b, i) => ({ from: i === 0 ? null : b.from, binding: b.verifier, authority: i === 0 ? authority : [] }))

function sequenceStateRoot(chain: SequenceChain, order: readonly string[], refused: string): string {
  const times = [chain.atMs, chain.authorityMs, chain.floorMs].map(t => Number.isFinite(t) ? t : null)
  return casRef(computeCasHash(encodeKernelCbor({ format: SEQUENCE_STATE_FORMAT, height: chain.height, head: chain.head, times, order: [...order], refused })))
}

/** Whether a domain is on the lane from the genesis on. */
function startsSequenced(genesis: DomainLogGenesis, domain: string): boolean {
  return isSequencePolicy(genesisRecordOf(genesis, domain)?.finality.policy)
}

async function verifySequenceCertificate(c: FinalityCertificate, cas: ContentAddressedStore, genesis: DomainLogGenesis, ceiling: number): Promise<FinalityVerdict> {
  if (!startsSequenced(genesis, c.domain) || c.cut.lane !== 'settled-sequence') return fail('cut')
  if (c.quota !== null) fail('quota')
  const keyOf = await readKeys(cas, c.keys), authorityFacts = await readFacts(cas, genesis, AUTHORITY_DOMAIN, c.segments[0]!.authority, keyOf)
  await prepareAuthorityHooks({ entries: authorityFacts.map(f => f.said) })
  const fixed = new Set(authorityFacts.map(f => f.said.id))
  const expected = (await verifyNested(cas, c.authority!)).decided.accepted
  if (fixed.size !== expected.length || expected.some(id => !fixed.has(id))) fail('segment-authority')
  // The bindings those facts state, never those the certificate does
  const authority = sequenceBindings(genesis, c.domain, authorityFacts, ceiling)
  if (bytesToHex(encodeKernelCbor(c.segments)) !== bytesToHex(encodeKernelCbor(sequenceSegments(authority.bindings, c.segments[0]!.authority)))) fail('binding')
  const evidence: SequenceCertificate[] = []
  for (const r of c.evidence) evidence.push(decodeKernelCbor((await node(cas, r, 'evidence')).bytes) as SequenceCertificate)
  const { order, refused: refusedIds, chain } = await decideSequence(genesis, c.domain, authority, await readHeldFacts(cas, c.held), evidence, ceiling)
  if (chain.height !== c.cut.height || chain.head !== c.cut.head) fail('cut-not-reached')
  if (chain.atMs !== c.cut.atMs || chain.authorityMs !== c.cut.authorityMs) fail('cut-times')
  const [accepted, refused] = await Promise.all([readDecidedSet(cas, c.decided.accepted), readDecidedSet(cas, c.decided.refused)])
  if (accepted.length !== c.decided.count.accepted || refused.length !== c.decided.count.refused) fail('decided-count')
  const same = (a: readonly string[], b: ReadonlySet<string>) => a.length === b.size && a.every(id => b.has(id))
  if (!same(accepted, new Set(order)) || !same(refused, refusedIds)) fail('decided-mismatch')
  if (sequenceStateRoot(chain, order, c.decided.refused) !== c.end.verifierStateRoot) fail('end-state')
  return { cut: c.cut, decided: { accepted, refused }, end: c.end, order }
}

/**
 * Certify a `settled-sequence` domain through its last settled batch: `certificates`, one a height
 * from 1, over the held facts, under the authority domain's certificate.
 */
export async function createSequenceFinalityCertificate(cas: ContentAddressedStore, input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly authority: string
  /** The authority facts `authority` accepted. */
  readonly authorityFacts: readonly WholeEntry[]
  readonly held: ReadonlyMap<string, FinalityHeldFact>
  readonly certificates: readonly SequenceCertificate[]
}): Promise<{ readonly certificate: FinalityCertificate; readonly ref: string }> {
  if (!startsSequenced(input.genesis, input.domain)) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:binding')
  if (input.certificates.length === 0) throw new Error('FINALITY_CERTIFICATE_NOTHING_FINAL')
  const nested = await verifyNested(cas, input.authority)
  if (nested.cut.lane !== 'authored-order') return fail('authority')
  const certificates = [...input.certificates].sort((a, b) => a.batch.height - b.batch.height)
  const ceiling = Math.max(nested.cut.finalThroughMs, input.genesis.createdAtMs - 1)
  await prepareAuthorityHooks({ entries: input.authorityFacts.map(f => f.said) })
  const bindings = sequenceBindings(input.genesis, input.domain, input.authorityFacts, ceiling)
  const { order, refused: refusedIds, chain } = await decideSequence(input.genesis, input.domain, bindings, input.held, certificates, ceiling)
  const authorityRefs = await putFacts(cas, input.authorityFacts)
  const put = async (value: unknown) => casRef(await cas.put(encodeKernelCbor(value), [], 'public'))
  const [accepted, refused, held] = await Promise.all([putDecidedSet(cas, order), putDecidedSet(cas, refusedIds), putHeldFacts(cas, input.held)])
  const certificate = validateFinalityCertificate({
    format: FINALITY_CERTIFICATE_FORMAT, genesis: casRef(await cas.put(genesisBytes(input.genesis), [], 'public')), domain: input.domain, authority: input.authority,
    cut: { lane: 'settled-sequence', height: chain.height, head: chain.head, atMs: chain.atMs, authorityMs: chain.authorityMs },
    segments: sequenceSegments(bindings.bindings, authorityRefs),
    evidence: await Promise.all(certificates.map(put)), keys: await putSigners(cas, input.authorityFacts, [], () => null), held, start: null,
    decided: { accepted, refused, count: { accepted: order.length, refused: refusedIds.size } },
    end: { verifierStateRoot: sequenceStateRoot(chain, order, refused) },
    quota: null,
  })
  const ref = await putFinalityCertificate(cas, certificate)
  // What a stranger will check, checked here once
  await verifyFinalityCertificate(certificate, cas)
  return { certificate, ref }
}

async function genesisAt(cas: ContentAddressedStore, r: string): Promise<DomainLogGenesis> {
  const n = await node(cas, r, 'genesis')
  try { return readGenesis(n.bytes) } catch { return fail('genesis') }
}

const putFacts = async (cas: ContentAddressedStore, facts: readonly WholeEntry[]): Promise<string[]> =>
  [...new Set(await Promise.all(facts.map(async f => casRef(await cas.put(encodeWholeEntry(f), [], 'public')))))].sort()

async function readFacts(cas: ContentAddressedStore, genesis: DomainLogGenesis, domain: string, refs: readonly string[], keyOf: KeyOf, why = 'authority-fact'): Promise<WholeEntry[]> {
  const out: WholeEntry[] = []
  for (const r of new Set(refs)) {
    const whole = await decodeWholeEntry((await node(cas, r, why)).bytes, genesis.logId, domain, keyOf)
    // Only what everybody may read is certified by its entries
    if (whole === null || whole.contents !== undefined) return fail(why)
    out.push(whole)
  }
  return out
}

/** The keys that a certificate names. */
async function readKeys(cas: ContentAddressedStore, refs: readonly string[]): Promise<KeyOf> {
  return keysBeside(await Promise.all(refs.map(async r => keyInNode((await node(cas, r, 'keys')).bytes) ?? fail('keys'))))
}

/** The keys of those who signed `entries` and `votes`, as a certificate names them. */
const putSigners = async (cas: ContentAddressedStore, entries: readonly WholeEntry[], votes: readonly OpenedEntry[], keyOf: KeyOf): Promise<string[]> =>
  (await putKeys(cas, wholeKeys([...entries, ...votes].flatMap(({ entry }) => signersOf([entry])), keysBeside(entries.flatMap(f => f.keys), keyOf)))).map(casRef)

async function readEvidence(cas: ContentAddressedStore, refs: readonly string[]): Promise<OpenedEntry[]> {
  const out: OpenedEntry[] = []
  for (const r of refs) {
    const item = record(decodeKernelCbor((await node(cas, r, 'evidence')).bytes), 'evidence')
    exact(item, ['entry', 'sealing'], 'evidence')
    if (!(item.entry instanceof Uint8Array) || (item.sealing !== null && !(item.sealing instanceof Uint8Array && item.sealing.length === 32))) fail('evidence')
    out.push(item as unknown as OpenedEntry)
  }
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
  if (c.start !== null) throw new Error('FINALITY_CERTIFICATE_UNSUPPORTED:start')
  const genesis = await genesisAt(cas, c.genesis)
  if (c.domain !== AUTHORITY_DOMAIN && !genesis.domains.some(d => d.domain === c.domain)) fail('domain')
  let ceiling: number | null = null
  if (c.authority !== null) {
    const nested = await verifyNested(cas, c.authority)
    const bound = nested.cut
    if (nested.domain !== AUTHORITY_DOMAIN || nested.genesis !== c.genesis || bound.lane !== 'authored-order') return fail('authority')
    ceiling = bound.finalThroughMs
    if (c.cut.lane === 'settled-sequence') return verifySequenceCertificate(c, cas, genesis, Math.max(ceiling, genesis.createdAtMs - 1))
    if (c.cut.finalThroughMs > ceiling) fail('cut-beyond-authority')
  }
  if (c.cut.lane !== 'authored-order') return fail('cut')
  const held = await readHeldFacts(cas, c.held)
  // The signer context: exactly the authority facts the authority certificate accepted (for the
  // authority domain, exactly its held facts), so none can be left out to change a signer set
  const keyOf = await readKeys(cas, c.keys), authorityFacts = await readFacts(cas, genesis, AUTHORITY_DOMAIN, c.segments[0]!.authority, keyOf)
  await prepareAuthorityHooks({ entries: authorityFacts.map(f => f.said) })
  const fixed = new Set(authorityFacts.map(f => f.said.id))
  const expected = c.authority === null ? [...held.keys()] : (await verifyNested(cas, c.authority)).decided.accepted
  if (fixed.size !== expected.length || expected.some(id => !fixed.has(id))) fail('segment-authority')
  const base = { genesis, domain: c.domain, authorityFacts, held, evidence: await readEvidence(cas, c.evidence), keyOf, ceiling }
  let decision: Decision
  if (quotaApplies(base) !== (c.quota !== null)) fail('quota')
  if (c.quota !== null) {
    // Every held fact itself, at the time the held map shows, so none can be left out of a count
    const heldAs = async (domain: string, refs: readonly string[], map: ReadonlyMap<string, FinalityHeldFact>) => {
      const facts = await readFacts(cas, genesis, domain, refs, keyOf, 'quota-fact')
      if (facts.length !== map.size || facts.some(f => map.get(f.said.id)?.shownTime !== f.said.head.at)) fail('quota-facts')
      return facts
    }
    const facts = await heldAs(c.domain, c.quota.facts, held)
    // Every other public domain, each with its own evidence: the window is the cut they all reach
    const names = quotaPeerDomains(genesis, c.domain)
    if (c.quota.peers.length !== names.length || c.quota.peers.some((p, i) => p.domain !== names[i])) fail('quota-peers')
    const peers: QuotaDomain[] = []
    for (const p of c.quota.peers) {
      const peerHeld = await readHeldFacts(cas, p.held)
      peers.push({ domain: p.domain, held: peerHeld, evidence: await readEvidence(cas, p.evidence), facts: await heldAs(p.domain, p.facts, peerHeld) })
    }
    const outcome = quotaOutcome(base, facts, peers)
    if (outcome.window !== c.quota.window) fail('quota-window')
    if (finalityExclusionCommitment(outcome.excluded) !== c.quota.excluded) fail('quota-mismatch')
    decision = committedDecision(outcome)
  } else decision = mustDecide(base)
  // The bindings the accepted authority facts state, never those the certificate does: signers a
  // rotation replaced decide nothing after it
  if (bytesToHex(encodeKernelCbor(c.segments)) !== bytesToHex(encodeKernelCbor(anchorSegmentsStated(decision.bindings, c.segments[0]!.authority)))) fail('binding')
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
  readonly authorityFacts: readonly WholeEntry[]
  readonly held: ReadonlyMap<string, FinalityHeldFact>
  readonly evidence: readonly OpenedEntry[]
  /** The keys of who signed the evidence, that of `peers` included (`LogSession.keyOf`). */
  readonly keyOf: KeyOf
  /** The held facts themselves: required when the guest limits apply to the domain. */
  readonly facts?: readonly WholeEntry[]
  /** Every other public domain's held facts, their map and evidence: required when the guest limits apply and the log has more than one public domain. */
  readonly peers?: readonly { readonly domain: string; readonly held: ReadonlyMap<string, FinalityHeldFact>; readonly evidence: readonly OpenedEntry[]; readonly facts: readonly WholeEntry[] }[]
}): Promise<{ readonly certificate: FinalityCertificate; readonly ref: string }> {
  await prepareAuthorityHooks({ entries: input.authorityFacts.map(f => f.said) })
  let ceiling: number | null = null
  if (input.authority !== null) {
    const nested = await verifyNested(cas, input.authority)
    if (nested.cut.lane !== 'authored-order') return fail('authority')
    ceiling = nested.cut.finalThroughMs
  }
  const base = { genesis: input.genesis, domain: input.domain, authorityFacts: input.authorityFacts, held: input.held, evidence: input.evidence, keyOf: input.keyOf, ceiling }
  const allHeld = (facts: readonly WholeEntry[], held: ReadonlyMap<string, FinalityHeldFact>) => facts.length === held.size && facts.every(f => held.has(f.said.id))
  let quota: FinalityCertificate['quota'] = null, decision: Decision
  if (quotaApplies(base)) {
    const facts = input.facts ?? []
    if (!allHeld(facts, input.held)) throw new Error('FINALITY_CERTIFICATE_QUOTA_FACTS')
    const names = quotaPeerDomains(input.genesis, input.domain)
    const given = [...input.peers ?? []].sort((a, b) => a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0)
    if (given.length !== names.length || given.some((p, i) => p.domain !== names[i] || !allHeld(p.facts, p.held))) throw new Error('FINALITY_CERTIFICATE_QUOTA_PEERS')
    const outcome = quotaOutcome(base, facts, given)
    if (outcome.window === null) throw new Error('FINALITY_CERTIFICATE_NOTHING_FINAL')
    decision = committedDecision(outcome)
    quota = {
      facts: await putFacts(cas, facts), excluded: finalityExclusionCommitment(outcome.excluded), window: outcome.window,
      peers: await Promise.all(given.map(async p => ({
        domain: p.domain, held: await putHeldFacts(cas, p.held), facts: await putFacts(cas, p.facts),
        evidence: await Promise.all(p.evidence.map(async s => casRef(await cas.put(encodeKernelCbor(s), [], 'public')))),
      }))),
    }
  } else decision = mustDecide(base)
  if (decision.finalThroughMs === null) throw new Error('FINALITY_CERTIFICATE_NOTHING_FINAL')
  const genesis = casRef(await cas.put(genesisBytes(input.genesis), [], 'public'))
  const authorityRefs = await putFacts(cas, input.authorityFacts)
  const evidence = await Promise.all(input.evidence.map(async s => casRef(await cas.put(encodeKernelCbor(s), [], 'public'))))
  const [accepted, refused, held] = await Promise.all([putDecidedSet(cas, decision.accepted), putDecidedSet(cas, decision.refused), putHeldFacts(cas, input.held)])
  const certificate = validateFinalityCertificate({
    format: FINALITY_CERTIFICATE_FORMAT, genesis, domain: input.domain, authority: input.authority,
    cut: { lane: 'authored-order', finalThroughMs: decision.finalThroughMs },
    segments: anchorSegmentsStated(decision.bindings, authorityRefs),
    evidence, held, start: null,
    // Those of the guest count's too, where there is one
    keys: await putSigners(cas, [...input.authorityFacts, ...quota === null ? [] : [...input.facts ?? [], ...(input.peers ?? []).flatMap(p => p.facts)]], [...input.evidence, ...quota === null ? [] : (input.peers ?? []).flatMap(p => p.evidence)], input.keyOf),
    decided: { accepted, refused, count: { accepted: decision.accepted.size, refused: decision.refused.size } },
    end: { verifierStateRoot: stateRoot(decision.book, accepted, refused, decision.finalThroughMs) },
    quota,
  })
  return { certificate, ref: await putFinalityCertificate(cas, certificate) }
}

/**
 * Certify `domain` from what one replica holds: the authority domain's certificate first, then the
 * domain's, each from the replica's held facts and votes (taken by date).
 * Returns the domain certificate's ref and the ids it accepted.
 */
export async function certifyDomain(cas: ContentAddressedStore, input: {
  readonly genesis: DomainLogGenesis
  readonly domain: string
  readonly authorityFacts: readonly WholeEntry[]
  readonly facts: readonly WholeEntry[]
  /** The votes on the authority domain and on `domain` (`LogSession.openedVotes`). */
  readonly authorityVotes: readonly OpenedEntry[]
  readonly votes: readonly OpenedEntry[]
  /** The keys of who gave them (`LogSession.keyOf`). */
  readonly keyOf: KeyOf
  /** A `settled-sequence` domain's certificates, one a height (`LogSession.sequenceCertificates`); `votes` then says nothing. */
  readonly certificates?: readonly SequenceCertificate[]
  /** The other public domains' held entries and votes (the guest limits count across them; unused otherwise). */
  readonly peers?: readonly { readonly domain: string; readonly facts: readonly WholeEntry[]; readonly votes: readonly OpenedEntry[] }[]
}): Promise<{ readonly ref: string; readonly certificate: FinalityCertificate; readonly accepted: ReadonlySet<string> }> {
  const held = (facts: readonly WholeEntry[]) => new Map(facts.map(f => [f.said.id, { shownTime: f.said.head.at }]))
  const dated = (domain: string, votes: readonly OpenedEntry[]) => votes.map(vote => { const { entry, id } = readOpened(input.genesis.logId, votesDomain(domain), vote); return { vote, at: entry.head.at ?? 0, id: bytesToHex(id) } })
    .sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).map(({ vote }) => vote)
  const authority = await createFinalityCertificate(cas, {
    genesis: input.genesis, domain: AUTHORITY_DOMAIN, authority: null, authorityFacts: input.authorityFacts, held: held(input.authorityFacts), evidence: dated(AUTHORITY_DOMAIN, input.authorityVotes), keyOf: input.keyOf,
  })
  const authorityAccepted = new Set(await readDecidedSet(cas, authority.certificate.decided.accepted))
  if (input.domain === AUTHORITY_DOMAIN) return { ...authority, accepted: authorityAccepted }
  if (startsSequenced(input.genesis, input.domain)) {
    const domain = await createSequenceFinalityCertificate(cas, {
      genesis: input.genesis, domain: input.domain, authority: authority.ref, authorityFacts: input.authorityFacts.filter(f => authorityAccepted.has(f.said.id)),
      held: held(input.facts), certificates: input.certificates ?? [],
    })
    return { ...domain, accepted: new Set(await readDecidedSet(cas, domain.certificate.decided.accepted)) }
  }
  // The signer context is the authority facts the authority certificate accepted, not every one held
  const domain = await createFinalityCertificate(cas, {
    genesis: input.genesis, domain: input.domain, authority: authority.ref, authorityFacts: input.authorityFacts.filter(f => authorityAccepted.has(f.said.id)),
    held: held(input.facts), evidence: dated(input.domain, input.votes), keyOf: input.keyOf, facts: input.facts,
    peers: (input.peers ?? []).map(p => ({ domain: p.domain, held: held(p.facts), evidence: dated(p.domain, p.votes), facts: p.facts })),
  })
  return { ...domain, accepted: new Set(await readDecidedSet(cas, domain.certificate.decided.accepted)) }
}
