/**
 * Anchor statements and finality for page logs (docs/FINALITY.md).
 *
 * A signer named by the log's settlement policy keeps one hash chain of statements per domain:
 * "at my time `atMs` I hold these entries". Each signer votes on each fact through its own chain:
 * it accepts a fact it listed no later than its first statement dated `slackMs` after the fact's
 * author time, and vetoes a fact it had not listed by then. A fact is accepted with `q` accepting
 * signers and refused (`late`) with `n - q + 1` vetoing ones; the quorums intersect, so no fact is
 * both, and every replica holding the same statements decides the same. Nothing here reads a clock.
 */
import { bytesToHex, concatBytes, equalBytes, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'

export type SettlementSignerRole = 'owner' | 'admin'
export type SettlementQuorum = number | 'majority' | 'all' | 'any'

/** Who anchors a log or domain, and how its windows close (genesis `settlement`, `DomainRecord.settlement`). */
export type SettlementPolicy =
  | 'none'
  | {
      readonly signers: { readonly roles?: readonly SettlementSignerRole[]; readonly keys?: readonly string[] }
      readonly quorum?: SettlementQuorum
      /** How long after a fact's author time signers may still list it (the bounded rewrite window). */
      readonly slackMs?: number
      /** Least time between two statements of one signer for one domain. */
      readonly intervalMs?: number
      /** Facts and statements dated further ahead of a replica's clock are held until due. */
      readonly maxFutureSkewMs?: number
    }

export interface ResolvedSettlement {
  readonly roles: readonly SettlementSignerRole[]
  readonly keys: readonly string[]
  readonly quorum: SettlementQuorum
  readonly slackMs: number
  readonly intervalMs: number
  readonly maxFutureSkewMs: number
}

export const DEFAULT_SETTLEMENT = Object.freeze({
  signers: Object.freeze({ roles: Object.freeze(['owner', 'admin'] as const) }),
  quorum: 'majority',
  slackMs: 600_000,
  intervalMs: 60_000,
  maxFutureSkewMs: 60_000,
}) satisfies SettlementPolicy

/** A policy where one key (typically a service's `anchorKeyHex`) anchors alone. */
export function notaryPolicy(keyHex: string, options: Omit<Exclude<SettlementPolicy, 'none'>, 'signers' | 'quorum'> = {}): SettlementPolicy {
  return { ...options, signers: { keys: [keyHex] }, quorum: 1 }
}

/** A fixed committee of keys with a quorum of them. */
export function committeePolicy(keys: readonly string[], quorum: SettlementQuorum, options: Omit<Exclude<SettlementPolicy, 'none'>, 'signers' | 'quorum'> = {}): SettlementPolicy {
  return { ...options, signers: { keys: [...keys] }, quorum }
}

const HEX_KEY = /^[0-9a-f]{3904}$/u
const HASH = /^[0-9a-f]{64}$/u

/** Why `policy` cannot be used, or null. */
export function settlementPolicyProblem(policy: SettlementPolicy): string | null {
  if (policy === 'none') return null
  if (typeof policy !== 'object' || policy === null || typeof policy.signers !== 'object' || policy.signers === null) return 'signers required'
  const roles = policy.signers.roles ?? []
  const keys = policy.signers.keys ?? []
  if (!Array.isArray(roles) || !roles.every(r => r === 'owner' || r === 'admin')) return 'roles must be owner or admin'
  if (!Array.isArray(keys) || !keys.every(k => typeof k === 'string' && HEX_KEY.test(k))) return 'keys must be ML-DSA-65 public keys (hex)'
  if (new Set(keys).size !== keys.length) return 'keys must be distinct'
  if (roles.length === 0 && keys.length === 0) return 'at least one signer role or key'
  const q = policy.quorum ?? 'majority'
  if (typeof q === 'number' ? !Number.isSafeInteger(q) || q < 1 : !['majority', 'all', 'any'].includes(q)) return 'quorum must be a positive integer, majority, all or any'
  for (const [name, value] of [['slackMs', policy.slackMs], ['intervalMs', policy.intervalMs], ['maxFutureSkewMs', policy.maxFutureSkewMs]] as const) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 0 || value > 365 * 86_400_000)) return `${name} must be a non-negative integer of at most a year`
  }
  return null
}

export function resolveSettlement(policy: SettlementPolicy | undefined): ResolvedSettlement | null {
  const p: SettlementPolicy = policy ?? DEFAULT_SETTLEMENT
  if (p === 'none') return null
  const problem = settlementPolicyProblem(p)
  if (problem !== null) throw new Error(`SETTLEMENT_POLICY_INVALID: ${problem}`)
  return {
    roles: [...(p.signers.roles ?? [])],
    keys: [...(p.signers.keys ?? [])],
    quorum: p.quorum ?? 'majority',
    slackMs: p.slackMs ?? DEFAULT_SETTLEMENT.slackMs,
    intervalMs: p.intervalMs ?? DEFAULT_SETTLEMENT.intervalMs,
    maxFutureSkewMs: p.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs,
  }
}

/** The accept quorum `q` among `n` signers (`n - q + 1` vetoes refuse). */
export function quorumOf(quorum: SettlementQuorum, n: number): number {
  if (n <= 0) return 1
  if (quorum === 'all') return n
  if (quorum === 'any') return 1
  if (quorum === 'majority') return Math.floor(n / 2) + 1
  return Math.min(quorum, n)
}

// --- Statements ---

/** At most this many entries per statement (a signer with more signs several). */
export const MAX_ANCHOR_COVERS = 4096

export type AnchorCover = readonly [entryId: string, authorTime: number | null]

export interface AnchorStatement {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  /** The signer's ML-DSA-65 public key (hex). */
  readonly signer: string
  readonly seq: number
  /** Hash of the signer's statement `seq - 1` for this domain; null at seq 0. */
  readonly prev: string | null
  /** The signer's clock; never decreases along its chain. */
  readonly atMs: number
  /** Entries newly listed, ascending by id, each with the author time the entry shows (null: hidden). */
  readonly covers: readonly AnchorCover[]
  readonly signature: Uint8Array
}

export type AnchorStatementBody = Omit<AnchorStatement, 'v' | 'signature'>

function statementBytes(s: AnchorStatementBody): Uint8Array {
  return concatBytes(utf8('chronolog/anchor/v1'), encodeKernelCbor([s.logId, s.domain, s.signer, s.seq, s.prev, s.atMs, s.covers.map(c => [c[0], c[1]])]))
}

/** Why the statement's fields are malformed, or null (the signature is checked separately). */
export function anchorStatementProblem(s: AnchorStatement): string | null {
  if (s === null || typeof s !== 'object' || s.v !== 1) return 'version'
  if (typeof s.logId !== 'string' || !HASH.test(s.logId)) return 'logId'
  if (typeof s.domain !== 'string' || s.domain.length === 0 || s.domain.length > 256) return 'domain'
  if (typeof s.signer !== 'string' || !HEX_KEY.test(s.signer)) return 'signer'
  if (!Number.isSafeInteger(s.seq) || s.seq < 0) return 'seq'
  if (s.seq === 0 ? s.prev !== null : typeof s.prev !== 'string' || !HASH.test(s.prev)) return 'prev'
  if (!Number.isSafeInteger(s.atMs) || s.atMs < 0 || s.atMs >= 1e15) return 'atMs'
  if (!Array.isArray(s.covers) || s.covers.length > MAX_ANCHOR_COVERS) return 'covers'
  let last = ''
  for (const c of s.covers) {
    if (!Array.isArray(c) || c.length !== 2 || typeof c[0] !== 'string' || !HASH.test(c[0]) || c[0] <= last) return 'covers'
    if (c[1] !== null && (!Number.isSafeInteger(c[1]) || c[1] < 0)) return 'covers'
    last = c[0]
  }
  if (!(s.signature instanceof Uint8Array)) return 'signature'
  return null
}

export function anchorStatementHash(s: AnchorStatementBody): string {
  return bytesToHex(sha256Sync(statementBytes(s)))
}

export function signAnchorStatement(signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }, body: Omit<AnchorStatementBody, 'signer'>): AnchorStatement {
  const full: AnchorStatementBody = { ...body, signer: bytesToHex(signer.publicKey), covers: [...body.covers].sort((a, b) => (a[0] < b[0] ? -1 : 1)) }
  const statement: AnchorStatement = { v: 1, ...full, signature: signMLDSA65Sync(signer.signingSeed, statementBytes(full)) }
  const problem = anchorStatementProblem(statement)
  if (problem !== null) throw new Error(`ANCHOR_STATEMENT_INVALID: ${problem}`)
  return statement
}

/** The statement's signature as a compute pool check (`prewarmSignatures`), or null when it is malformed. */
export function anchorSignatureCheck(s: AnchorStatement): { readonly mldsa: { readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array } } | null {
  try {
    return anchorStatementProblem(s) === null ? { mldsa: { publicKey: hexToBytes(s.signer), message: statementBytes(s), signature: s.signature } } : null
  } catch {
    return null
  }
}

export function verifyAnchorStatement(s: AnchorStatement): boolean {
  try {
    return anchorStatementProblem(s) === null && verifyMLDSA65Sync(hexToBytes(s.signer), statementBytes(s), s.signature)
  } catch {
    return false
  }
}

/** Two statements of one signer at one position: the proof that it equivocated. */
export interface AnchorEquivocation {
  readonly domain: string
  readonly signer: string
  readonly seq: number
  readonly a: AnchorStatement
  readonly b: AnchorStatement
}

interface Chain {
  /** Statements seq 0..n-1, verified and linked. */
  readonly statements: AnchorStatement[]
  readonly hashes: string[]
  /** First seq listing each id, with the listed time. */
  readonly listed: Map<string, { readonly seq: number; readonly t: number | null }>
  /** Statements past a gap, by seq, until their predecessors arrive. */
  readonly waiting: Map<number, AnchorStatement>
  /** Set when the signer equivocated: its statements from this seq on are ignored. */
  forkedAt: number | null
}

export type AnchorAddResult = 'added' | 'known' | 'waiting' | 'equivocation' | 'invalid'

/** The statements one replica holds for one domain, chained per signer. */
export class AnchorBook {
  readonly logId: string
  readonly domain: string
  readonly #chains = new Map<string, Chain>()
  readonly #equivocations: AnchorEquivocation[] = []
  #version = 0

  /** Called with each item the book links (a statement appended to its chain, a fork found). */
  readonly #onEvidence: ((e: AnchorEvidence) => void) | undefined

  constructor(logId: string, domain: string, onEvidence?: (e: AnchorEvidence) => void) {
    this.logId = logId
    this.domain = domain
    this.#onEvidence = onEvidence
  }

  /** Changes whenever a statement is taken (callers cache decisions on it). */
  get version(): number { return this.#version }
  get equivocations(): readonly AnchorEquivocation[] { return this.#equivocations }
  signers(): string[] { return [...this.#chains.keys()] }

  #chain(signer: string): Chain {
    let c = this.#chains.get(signer)
    if (c === undefined) this.#chains.set(signer, c = { statements: [], hashes: [], listed: new Map(), waiting: new Map(), forkedAt: null })
    return c
  }

  /**
   * Take a statement: verified, linked to its predecessor (held until it arrives), equivocation
   * recorded. A copy of a statement held (same body, same signature bytes) is 'known' without
   * checking its signature again; anything that changes the book is verified first, unless
   * `signatureChecked` (this device's own store, which holds only statements it verified).
   */
  add(s: AnchorStatement, signatureChecked = false): AnchorAddResult {
    if (s === null || typeof s !== 'object' || s.logId !== this.logId || s.domain !== this.domain || anchorStatementProblem(s) !== null) return 'invalid'
    const hash = anchorStatementHash(s)
    const known = this.#chains.get(s.signer)
    const copy = known === undefined ? undefined : s.seq < known.statements.length ? known.statements[s.seq] : known.waiting.get(s.seq)
    if (copy !== undefined && equalBytes(copy.signature, s.signature) && anchorStatementHash(copy) === hash) return 'known'
    if (!signatureChecked && !verifyAnchorStatement(s)) return 'invalid'
    const c = this.#chain(s.signer)
    const held = c.waiting.get(s.seq)
    if (s.seq < c.statements.length) {
      if (c.hashes[s.seq] === hash) return 'known'
      this.#fork(c, s.seq, c.statements[s.seq]!, s)
      return 'equivocation'
    }
    if (s.seq > c.statements.length) {
      if (held !== undefined) {
        if (anchorStatementHash(held) === hash) return 'known'
        this.#fork(c, s.seq, held, s)
        return 'equivocation'
      }
      if (c.waiting.size >= 4096) return 'invalid'
      c.waiting.set(s.seq, s)
      return 'waiting'
    }
    const result = this.#append(c, s, hash)
    if (result !== 'added') return result
    for (let next = c.waiting.get(c.statements.length); next !== undefined; next = c.waiting.get(c.statements.length)) {
      c.waiting.delete(next.seq)
      if (this.#append(c, next, anchorStatementHash(next)) !== 'added') break
    }
    return 'added'
  }

  #append(c: Chain, s: AnchorStatement, hash: string): AnchorAddResult {
    const prev = c.statements.at(-1)
    if (prev !== undefined && s.prev !== c.hashes.at(-1)) {
      // Signed over a different predecessor: the signer signed two statements at seq - 1
      this.#fork(c, s.seq - 1, prev, s)
      return 'equivocation'
    }
    // A chain whose clock runs backwards cannot be extended (its signer is faulty)
    if (prev !== undefined && s.atMs < prev.atMs) return 'invalid'
    c.statements.push(s)
    c.hashes.push(hash)
    for (const [id, t] of s.covers) if (!c.listed.has(id)) c.listed.set(id, { seq: s.seq, t })
    this.#version++
    this.#onEvidence?.({ kind: 'statement', signer: s.signer, seq: s.seq, atMs: s.atMs, covers: s.covers })
    return 'added'
  }

  #fork(c: Chain, seq: number, a: AnchorStatement, b: AnchorStatement): void {
    const before = c.forkedAt
    c.forkedAt = Math.min(seq, c.forkedAt ?? seq)
    if (c.forkedAt !== before) this.#onEvidence?.({ kind: 'fork', signer: a.signer, seq: c.forkedAt })
    if (this.#equivocations.some(e => e.signer === a.signer && e.seq === seq)) return
    this.#equivocations.push({ domain: this.domain, signer: a.signer, seq, a, b })
    this.#version++
  }

  /** The usable part of a signer's chain (up to an equivocation). */
  #usable(signer: string): { readonly c: Chain; readonly length: number } | null {
    const c = this.#chains.get(signer)
    if (c === undefined) return null
    return { c, length: c.forkedAt === null ? c.statements.length : Math.min(c.forkedAt, c.statements.length) }
  }

  /** Every statement held (linked ones, then those waiting on a gap), for storage and peers. */
  statements(): AnchorStatement[] {
    const out: AnchorStatement[] = []
    for (const c of this.#chains.values()) out.push(...c.statements, ...c.waiting.values())
    return out
  }

  /** The signer's last usable statement. */
  tip(signer: string): { readonly seq: number; readonly hash: string; readonly atMs: number } | undefined {
    const u = this.#usable(signer)
    if (u === null || u.length === 0) return undefined
    const s = u.c.statements[u.length - 1]!
    return { seq: s.seq, hash: u.c.hashes[u.length - 1]!, atMs: s.atMs }
  }

  /** The time of the signer's last usable statement, or -Infinity. */
  latestAtMs(signer: string): number {
    return this.tip(signer)?.atMs ?? Number.NEGATIVE_INFINITY
  }

  /** The newest statement time any signer holds here (authors clamp their clocks above it). */
  newestAtMs(): number {
    let best = Number.NEGATIVE_INFINITY
    for (const signer of this.#chains.keys()) best = Math.max(best, this.latestAtMs(signer))
    return best
  }

  /** Whether `signer` listed any of `aliases` in its usable chain. */
  listedBy(signer: string, aliases: readonly string[]): boolean {
    const u = this.#usable(signer)
    if (u === null) return false
    return aliases.some(id => { const at = u.c.listed.get(id); return at !== undefined && at.seq < u.length })
  }

  /**
   * What the finality verifier is fed (docs/SOVEREIGN_DOMAINS.md §3): every linked statement in seq
   * order per signer, then each signer's fork position. A verifier fed this evidence holds the same
   * state as one fed it statement by statement through `onEvidence`.
   */
  evidence(): AnchorEvidence[] {
    const out: AnchorEvidence[] = []
    for (const [signer, c] of this.#chains) {
      for (const st of c.statements) out.push({ kind: 'statement', signer, seq: st.seq, atMs: st.atMs, covers: st.covers })
    }
    for (const [signer, c] of this.#chains) if (c.forkedAt !== null) out.push({ kind: 'fork', signer, seq: c.forkedAt })
    return out
  }
}

// --- The anchor-quorum verifier: its state, its rules and the final cut ---

/**
 * One item of anchor evidence a finality verifier absorbs (docs/SOVEREIGN_DOMAINS.md §3): a
 * statement linked to its signer's chain (signature and link checked by `AnchorBook`), or the seq
 * from which a signer's chain is forked (its two statements there prove it equivocated).
 */
export type AnchorEvidence =
  | { readonly kind: 'statement'; readonly signer: string; readonly seq: number; readonly atMs: number; readonly covers: readonly AnchorCover[] }
  | { readonly kind: 'fork'; readonly signer: string; readonly seq: number }

interface VoteChain {
  readonly atMs: number[]
  readonly covers: (readonly AnchorCover[])[]
  /** First seq listing each id, with the listed time. */
  readonly listed: Map<string, { readonly seq: number; readonly t: number | null }>
  forkedAt: number | null
}

/**
 * The anchor-quorum verifier's state: per signer the chain of statement times and listings it was
 * fed, its fork position, and the final cut it last decided (the cut ratchets). The pinned program
 * (`rust/finality-verifiers`) keeps the same state in bytes; `encodeAnchorQuorumState` writes both.
 */
export class AnchorChains {
  readonly #chains = new Map<string, VoteChain>()
  /** The last final cut decided (null: none yet). A cut never moves back. */
  cut: number | null = null

  static of(evidence: Iterable<AnchorEvidence>): AnchorChains {
    const chains = new AnchorChains()
    for (const e of evidence) chains.absorb(e)
    return chains
  }

  /**
   * Take one item: a statement extends its signer's chain only at the next seq (the book links
   * them in order); a fork only ever moves earlier. Returns an undo for the change, or null.
   */
  absorb(e: AnchorEvidence): (() => void) | null {
    let c = this.#chains.get(e.signer)
    const created = c === undefined
    if (c === undefined) c = { atMs: [], covers: [], listed: new Map(), forkedAt: null }
    if (e.kind === 'fork') {
      if (c.forkedAt !== null && c.forkedAt <= e.seq) return null
      const before = c.forkedAt
      c.forkedAt = e.seq
      if (created) this.#chains.set(e.signer, c)
      const chain = c
      return () => { chain.forkedAt = before; if (created) this.#chains.delete(e.signer) }
    }
    if (e.seq !== c.atMs.length) return null
    if (created) this.#chains.set(e.signer, c)
    c.atMs.push(e.atMs)
    c.covers.push(e.covers)
    const added: string[] = []
    for (const [id, t] of e.covers) if (!c.listed.has(id)) { c.listed.set(id, { seq: e.seq, t }); added.push(id) }
    const chain = c
    return () => {
      chain.atMs.pop()
      chain.covers.pop()
      for (const id of added) chain.listed.delete(id)
      if (created) this.#chains.delete(e.signer)
    }
  }

  /** Every signer fed, ascending. */
  signers(): string[] { return [...this.#chains.keys()].sort() }

  /** A signer's chain as fed: statement times and listings in seq order, and its fork position. */
  chain(signer: string): { readonly atMs: readonly number[]; readonly covers: readonly (readonly AnchorCover[])[]; readonly forkedAt: number | null } | undefined {
    return this.#chains.get(signer)
  }

  #usable(signer: string): number {
    const c = this.#chains.get(signer)
    if (c === undefined) return 0
    return c.forkedAt === null ? c.atMs.length : Math.min(c.forkedAt, c.atMs.length)
  }

  /** The time of the signer's last usable statement, or -Infinity. */
  latestAtMs(signer: string): number {
    const length = this.#usable(signer)
    return length === 0 ? Number.NEGATIVE_INFINITY : this.#chains.get(signer)!.atMs[length - 1]!
  }

  /**
   * `signer`'s vote on a fact with author time `t` known by `aliases`: `accept` when it listed it
   * (with a matching time) no later than its first statement dated `t + slackMs`, `veto` when that
   * statement exists and it had not, else null.
   */
  vote(signer: string, aliases: readonly string[], t: number, slackMs: number): 'accept' | 'veto' | null {
    const length = this.#usable(signer)
    if (length === 0) return null
    const c = this.#chains.get(signer)!
    let cover = Number.POSITIVE_INFINITY
    for (const id of aliases) {
      const at = c.listed.get(id)
      if (at !== undefined && at.seq < length && (at.t === null || at.t === t)) cover = Math.min(cover, at.seq)
    }
    const deadline = deadlineOf(c.atMs, length, t + slackMs)
    if (deadline === null) return cover < Number.POSITIVE_INFINITY ? 'accept' : null
    return cover <= deadline ? 'accept' : 'veto'
  }

  /** Every id any usable chain lists, with the times listed for it. */
  listed(): Map<string, Set<number | null>> {
    const out = new Map<string, Set<number | null>>()
    for (const [signer, c] of this.#chains) {
      const length = this.#usable(signer)
      for (const [id, at] of c.listed) {
        if (at.seq >= length) continue
        let times = out.get(id)
        if (times === undefined) out.set(id, times = new Set())
        times.add(at.t)
      }
    }
    return out
  }
}

/** The first seq below `length` with `atMs >= at` (a chain's times never decrease), or null. */
function deadlineOf(atMs: readonly number[], length: number, at: number): number | null {
  let lo = 0, hi = length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (atMs[mid]! >= at) hi = mid
    else lo = mid + 1
  }
  return lo < length ? lo : null
}

/**
 * The veto count that refuses a fact among `n` signers with accept quorum `q`: `n + f - q + 1`, for
 * `f = min(n - q, floor((q - 1) / 2))` equivocating signers tolerated. Then `q + refuseAt > n + f`,
 * so even with `f` signers voting both ways on different replicas, no fact is accepted on one and
 * refused on another; and `q <= n - f`, `refuseAt <= n - f` keep both reachable by honest signers.
 * (Refusing at `n - q + 1` alone is unsafe under one equivocating signer once `n >= 4`.)
 */
export function refuseAtOf(q: number, n: number): number {
  const f = Math.min(n - q, Math.floor((q - 1) / 2))
  return n + f - q + 1
}

/** A fact a replica holds: its id, every id it is known by (inner id, envelope ids) and its author time. */
export interface HeldFact {
  readonly id: string
  readonly aliases: readonly string[]
  readonly t: number
}

/** The signers for author times from `from` (inclusive) until the next segment. */
export interface SignerSegment {
  readonly from: number
  readonly signers: readonly string[]
}

export type FactDecision = 'accepted' | 'refused' | 'undecided'

export interface DomainDecisions {
  readonly decisions: ReadonlyMap<string, FactDecision>
  /** The domain is final through this author time; null while nothing is. */
  readonly finalThroughMs: number | null
  /** Signers whose statements would move the cut now. */
  readonly waitingOn: readonly string[]
}

/** What `decideDomain` answers: decisions for the proposal only, and the cut over every held fact. */
export interface AnchorQuorumDecision extends DomainDecisions {
  /**
   * A held fact no statement lists, dated after this, is undecided and moves no cut: a fact this
   * device has just authored there needs no evaluation until new evidence arrives.
   */
  readonly quietAboveMs: number
}

/** What the anchor-quorum verifier is told beside its evidence (the authority domain fixes it). */
export interface AnchorQuorumContext {
  readonly policy: Pick<ResolvedSettlement, 'quorum' | 'slackMs'>
  /** The signer set for each author time, sorted by `from` (the first from -Infinity). */
  readonly segments: readonly SignerSegment[]
  /** `segments` hold for times up to this (an application domain's come from the authority's cut). */
  readonly signersKnownThrough: number
  /** The authority domain: a fact is decided only once every time before it is final. */
  readonly selfDetermined?: boolean
  /** The cut never passes this (the authority domain's final cut, for an application domain). */
  readonly ceiling?: number
  /** Facts at or before this are covered by a checkpoint and not held: their listings don't block. */
  readonly floor?: number
  /** Listings dated before this belong to an earlier finality segment and don't block this one. */
  readonly rangeFrom?: number
}

const before = (a: { readonly t: number; readonly id: string }, b: { readonly t: number; readonly id: string }): boolean =>
  a.t < b.t || (a.t === b.t && a.id < b.id)

/**
 * The anchor-quorum rules (docs/LEDGER_PORT.md, CR-7), deciding the facts of `proposal` (default:
 * every held fact) and the domain's final cut over every held fact:
 * - a fact is accepted once `q` signers of its segment accept it, and refused once `refuseAtOf(q, n)`
 *   veto it; facts outside the proposal are decided already and keep their decision;
 * - the cut stops before the first held fact not decided, at what `refuseAt` signers of each
 *   segment have sealed (their latest statement minus the slack), at the ceiling and where the
 *   segments are known; an entry listed but not held stops it at its listed time (anywhere, if its
 *   time is hidden) unless its vetoes already refuse it;
 * - the cut ratchets: it never moves below `chains.cut`.
 *
 * With `selfDetermined` (the authority domain, whose signer sets come from its own earlier facts),
 * a fact is decided only when every time before it is already final. Pure: the caller stores the
 * cut back into `chains.cut`.
 */
export function decideDomain(input: AnchorQuorumContext & {
  readonly chains: AnchorChains
  readonly held: readonly HeldFact[]
  /** The held facts to decide (those not decided yet); default all of them. */
  readonly proposal?: ReadonlySet<string>
}): AnchorQuorumDecision {
  const { chains, segments } = input
  const slack = input.policy.slackMs
  const held = [...input.held].sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const segmentAt = (t: number): SignerSegment | null => {
    if (t > input.signersKnownThrough) return null
    let found: SignerSegment | null = null
    for (const s of segments) { if (s.from <= t) found = s; else break }
    return found
  }
  const refuseAt = (seg: SignerSegment): number => refuseAtOf(quorumOf(input.policy.quorum, seg.signers.length), seg.signers.length)
  // Each segment's sealed bound: through which time `refuseAt` of its signers closed their windows
  const sealedBound = (seg: SignerSegment): number => {
    const n = seg.signers.length
    if (n === 0) return Number.NEGATIVE_INFINITY
    const latest = seg.signers.map(s => chains.latestAtMs(s)).sort((a, b) => (a > b ? -1 : a < b ? 1 : 0))
    return latest[refuseAt(seg) - 1]! - slack
  }
  // Every time up to the cut is sealed by `refuseAt` signers of its segment
  let sealedThrough = Math.min(input.ceiling ?? Number.POSITIVE_INFINITY, input.signersKnownThrough)
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!
    if (seg.from > sealedThrough) break
    const bound = sealedBound(seg)
    const end = i + 1 < segments.length ? segments[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
    if (bound < end) { sealedThrough = Math.min(sealedThrough, Math.max(bound, seg.from - 1)); break }
  }
  const tally = (seg: SignerSegment, aliases: readonly string[], t: number): { accepts: number; vetoes: number } => {
    let accepts = 0, vetoes = 0
    for (const s of seg.signers) {
      const vote = chains.vote(s, aliases, t, slack)
      if (vote === 'accept') accepts++
      else if (vote === 'veto') vetoes++
    }
    return { accepts, vetoes }
  }

  const decisions = new Map<string, FactDecision>()
  let cut = sealedThrough
  let firstUndecided: HeldFact | null = null
  for (const f of held) {
    const proposed = input.proposal === undefined || input.proposal.has(f.id)
    let decision: FactDecision = proposed ? 'undecided' : 'accepted'
    const seg = segmentAt(f.t)
    const determined = seg !== null && (!input.selfDetermined || (firstUndecided === null && f.t - 1 <= sealedThrough))
    if (proposed && determined) {
      const n = seg.signers.length
      const q = quorumOf(input.policy.quorum, n)
      const r = refuseAtOf(q, n)
      const { accepts, vetoes } = tally(seg, f.aliases, f.t)
      if (n > 0 && accepts >= q) decision = 'accepted'
      else if (n > 0 && vetoes >= r) decision = 'refused'
    }
    if (proposed) decisions.set(f.id, decision)
    if (decision === 'undecided') {
      if (firstUndecided === null) cut = Math.min(cut, f.t - 1)
      firstUndecided ??= f
    }
  }
  // A listed entry this replica does not hold blocks the cut at its listed time (any time, if
  // hidden), unless the vetoes it already has refuse it: a late listing never moves the cut back
  const heldIds = new Set(held.flatMap(f => f.aliases))
  for (const [id, times] of chains.listed()) {
    if (heldIds.has(id)) continue
    for (const t of times) {
      if (t === null) { cut = Number.NEGATIVE_INFINITY; continue }
      if (input.floor !== undefined && t <= input.floor) continue
      if (input.rangeFrom !== undefined && t < input.rangeFrom) continue
      const seg = segmentAt(t)
      const determined = seg !== null && seg.signers.length > 0 &&
        (!input.selfDetermined || (t - 1 <= sealedThrough && (firstUndecided === null || before({ t, id }, firstUndecided))))
      if (determined && tally(seg, [id], t).vetoes >= refuseAt(seg)) continue
      cut = Math.min(cut, t - 1)
    }
  }
  if (chains.cut !== null && !(cut >= chains.cut)) cut = chains.cut
  const finalThroughMs = Number.isFinite(cut) ? cut : null
  // Who would move the cut: signers of the segment at the cut whose windows lag (with nothing
  // final, behind the earliest held fact's window; every signer while nothing is held)
  const waitingOn: string[] = []
  const next = segmentAt(finalThroughMs === null ? Number.NEGATIVE_INFINITY : finalThroughMs + 1) ?? segments.at(-1)
  if (next !== undefined) {
    const target = (finalThroughMs === null ? held[0]?.t ?? Number.POSITIVE_INFINITY : finalThroughMs + 1) + slack
    for (const s of next.signers) if (!(chains.latestAtMs(s) >= target)) waitingOn.push(s)
  }
  let quietAboveMs = Number.NEGATIVE_INFINITY
  for (const seg of segments) for (const s of seg.signers) quietAboveMs = Math.max(quietAboveMs, chains.latestAtMs(s) - slack)
  return { decisions, finalThroughMs, waitingOn, quietAboveMs }
}
