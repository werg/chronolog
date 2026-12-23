/**
 * Anchor statements and finality for page logs (docs/FINALITY.md).
 *
 * A signer named by the log's settlement policy keeps one hash chain of statements per domain:
 * "at my time `atMs` I hold these entries". Each signer votes on each fact through its own chain:
 * it accepts a fact it listed no later than its first statement dated `slackMs` after the fact's
 * author time, and vetoes a fact it had not listed by then. Each signer weighs a positive integer
 * (1 unless the policy weighs its key; `W` the segment's total). A fact is accepted once its
 * accepting signers weigh `q` and refused (`late`) once its vetoing ones weigh `W - q + 1 + e`, `e`
 * the equivocating weight the policy tolerates: an accepting and a refusing quorum share weight
 * `e + 1`, at least one honest signer, so no fact is both on two replicas even when signers of
 * weight `e` show them different chains, and every replica holding the same statements decides the
 * same. Nothing here reads a clock.
 */
import { assertKnownOptions, bytesToHex, concatBytes, equalBytes, hexToBytes, optionKeys, perfCount, sha256Sync, utf8, isPrincipalId, principalOf, type PrincipalId } from '@chronolog/canonical'
import { signMLDSA65Sync, throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'
import { check as checkTree, Tree, WitnessError } from '@chronolog/state-tree'

export type SettlementSignerRole = 'owner' | 'admin'
export type SettlementQuorum = number | 'majority' | 'all' | 'any'

/**
 * A signer key a policy names: its public key (hex), weighing 1, or `{ key, weight }` for any other
 * positive integer weight (a weight of 1 is written as the bare key: one encoding per policy).
 */
export type SettlementKey = string | WeightedSigner

/** A key that weighs `weight` (a positive integer) in a policy's quorums (`committeePolicy`). */
export interface WeightedSigner {
  readonly key: string
  readonly weight: number
}

/**
 * The most the keys of one policy may weigh together. Weights are JSON numbers in the genesis and
 * the authority registers, so sums stay exact integers below 2^53 with room for the role holders
 * (at most `MAX_ROLE_WEIGHT` each); the verifier's byte ABI carries them as u64.
 */
export const MAX_SETTLEMENT_WEIGHT = 2 ** 52
export const MAX_ROLE_WEIGHT = 2 ** 16

/** Who anchors a log or domain, and how its windows close (genesis `settlement`, `DomainRecord.settlement`). */
export type SettlementPolicy =
  | 'none'
  | {
      readonly signers: {
        readonly roles?: readonly SettlementSignerRole[]
        /** What each role holder weighs whom `keys` doesn't name (an integer of at least 2; absent: 1). */
        readonly roleWeight?: number
        readonly keys?: readonly SettlementKey[]
      }
      readonly quorum?: SettlementQuorum
      /** How long after a fact's author time signers may still list it (the bounded rewrite window). */
      readonly slackMs?: number
      /** Least time between two statements of one signer for one domain. */
      readonly intervalMs?: number
      /** Facts and statements dated further ahead of a replica's clock are held until due. */
      readonly maxFutureSkewMs?: number
      /**
       * The weight of signers that may equivocate (show two replicas different chains) without the
       * replicas deciding a fact differently (`equivocatorsOf`; default 0, `committeePolicy`
       * declares `floor((W - 1) / 3)`). Each unit tolerated raises the refusal quorum by one: a fact
       * needs more vetoing weight to be refused, the cut needs more weight past its windows, and a
       * fact whose votes split with less than `q` accepting and less than the refusal quorum of
       * vetoing weight stays undecided for good (votes never change), holding the cut before it
       * (docs/FINALITY.md#equivocating-signers).
       */
      readonly equivocators?: number
    }

type SettlementPolicyBag = Exclude<SettlementPolicy, 'none'>
const SETTLEMENT_POLICY_OPTIONS = optionKeys<SettlementPolicyBag>()(['signers', 'quorum', 'slackMs', 'intervalMs', 'maxFutureSkewMs', 'equivocators'])
const SETTLEMENT_SIGNER_OPTIONS = optionKeys<SettlementPolicyBag['signers']>()(['roles', 'roleWeight', 'keys'])

/** Refuse a finality policy given as an option with a key it does not know (`OPTION_UNKNOWN:<key>`), its signers included. */
export function assertSettlementOptions(policy: SettlementPolicy | undefined, where: string): void {
  if (policy === undefined || policy === 'none') return
  assertKnownOptions(policy, SETTLEMENT_POLICY_OPTIONS, where)
  assertKnownOptions(policy.signers, SETTLEMENT_SIGNER_OPTIONS, `${where} signers`)
}

export interface ResolvedSettlement {
  readonly roles: readonly SettlementSignerRole[]
  /** The ids of the keys the policy names. */
  readonly keys: readonly PrincipalId[]
  /** Each named key's weight, by its id. */
  readonly weights: ReadonlyMap<string, number>
  /** The weight of a role holder no key names. */
  readonly roleWeight: number
  readonly quorum: SettlementQuorum
  readonly slackMs: number
  readonly intervalMs: number
  readonly maxFutureSkewMs: number
  /** Declared tolerated equivocators, or null for the default (`equivocatorsOf`). */
  readonly equivocators: number | null
}

export const DEFAULT_SETTLEMENT = Object.freeze({
  signers: Object.freeze({ roles: Object.freeze(['owner', 'admin'] as const) }),
  quorum: 'majority',
  slackMs: 600_000,
  intervalMs: 60_000,
  maxFutureSkewMs: 60_000,
}) satisfies SettlementPolicy

/** The timing options of `notaryPolicy` and `committeePolicy`: the policy less its signers and quorum. */
export type SettlementTimingOptions = Omit<SettlementPolicyBag, 'signers' | 'quorum'>
const SETTLEMENT_TIMING_OPTIONS = optionKeys<SettlementTimingOptions>()(['slackMs', 'intervalMs', 'maxFutureSkewMs', 'equivocators'])

/** A policy where one key (typically a service's `anchorKeyHex`) anchors alone. */
export function notaryPolicy(keyHex: string, options: SettlementTimingOptions = {}): SettlementPolicy {
  assertKnownOptions(options, SETTLEMENT_TIMING_OPTIONS, 'notaryPolicy')
  return { ...options, signers: { keys: [keyHex] }, quorum: 1 }
}

/**
 * The log's owners and administrators sign, and `serviceKeyHex` (a service's `anchorKeyHex`) breaks
 * their ties: each of them weighs 2, the service 1, and more than half of the total decides. The
 * service never decides against most of them, nor alone, and is needed only where they are split
 * evenly: with two administrators the log goes on when one of them is gone. In exchange, a service
 * that signs two histories can have replicas decide a fact differently (docs/FINALITY.md#policies).
 */
export function sharedPolicy(serviceKeyHex: string, options: SettlementTimingOptions = {}): SettlementPolicy {
  assertKnownOptions(options, SETTLEMENT_TIMING_OPTIONS, 'sharedPolicy')
  return { ...options, signers: { roles: [...DEFAULT_SETTLEMENT.signers.roles], roleWeight: 2, keys: [serviceKeyHex] }, quorum: 'majority' }
}

/**
 * A fixed committee of keys with a quorum of their weight: each signer a key (weighing 1) or
 * `{ key, weight }`, and `quorum` the weight that accepts (`'majority'`: more than half the total).
 * It tolerates equivocating weight `floor((W - 1) / 3)` unless `options.equivocators` says otherwise
 * (as a consensus engine's validators do; capped at `q - 1` by `equivocatorsOf`).
 */
export function committeePolicy(signers: readonly SettlementKey[], quorum: SettlementQuorum, options: SettlementTimingOptions = {}): SettlementPolicy {
  assertKnownOptions(options, SETTLEMENT_TIMING_OPTIONS, 'committeePolicy')
  const keys = signers.map(s => typeof s === 'string' || s?.weight !== 1 ? s : s.key)
  const total = keys.reduce((w, s) => w + (typeof s === 'string' ? 1 : s.weight), 0)
  return { equivocators: Math.floor((total - 1) / 3), ...options, signers: { keys }, quorum }
}

const HEX_KEY = /^[0-9a-f]{3904}$/u
const HASH = /^[0-9a-f]{64}$/u

/** A policy key's public key and weight, or null when it is neither a key nor a canonical `{ key, weight }`. */
function settlementKeyOf(k: unknown): { readonly key: string; readonly weight: number } | null {
  if (typeof k === 'string') return HEX_KEY.test(k) ? { key: k, weight: 1 } : null
  if (k === null || typeof k !== 'object' || Array.isArray(k)) return null
  const { key, weight } = k as Record<string, unknown>
  if (Object.keys(k).some(f => f !== 'key' && f !== 'weight') || typeof key !== 'string' || !HEX_KEY.test(key)) return null
  if (typeof weight !== 'number' || !Number.isSafeInteger(weight) || weight < 2) return null
  return { key, weight }
}

/** Why `policy` cannot be used, or null. */
export function settlementPolicyProblem(policy: SettlementPolicy): string | null {
  perfCount('anchor.policy.checked')
  if (policy === 'none') return null
  if (typeof policy !== 'object' || policy === null || typeof policy.signers !== 'object' || policy.signers === null) return 'signers required'
  const roles = policy.signers.roles ?? []
  const keys = policy.signers.keys ?? []
  if (!Array.isArray(roles) || !roles.every(r => r === 'owner' || r === 'admin')) return 'roles must be owner or admin'
  const { roleWeight } = policy.signers
  if (roleWeight !== undefined && (roles.length === 0 || !Number.isSafeInteger(roleWeight) || roleWeight < 2 || roleWeight > MAX_ROLE_WEIGHT)) {
    return `roleWeight must be an integer from 2 to ${MAX_ROLE_WEIGHT}, with roles`
  }
  if (!Array.isArray(keys)) return 'keys must be a list'
  const named = keys.map(settlementKeyOf)
  if (!named.every(k => k !== null)) return 'keys must be ML-DSA-65 public keys (hex), or { key, weight } with an integer weight of at least 2'
  if (new Set(named.map(k => k.key)).size !== keys.length) return 'keys must be distinct'
  if (named.reduce((w, k) => w + k.weight, 0) > MAX_SETTLEMENT_WEIGHT) return `keys may weigh at most ${MAX_SETTLEMENT_WEIGHT} together`
  if (roles.length === 0 && keys.length === 0) return 'at least one signer role or key'
  const q = policy.quorum ?? 'majority'
  if (typeof q === 'number' ? !Number.isSafeInteger(q) || q < 1 : !['majority', 'all', 'any'].includes(q)) return 'quorum must be a positive integer, majority, all or any'
  for (const [name, value] of [['slackMs', policy.slackMs], ['intervalMs', policy.intervalMs], ['maxFutureSkewMs', policy.maxFutureSkewMs]] as const) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 0 || value > 365 * 86_400_000)) return `${name} must be a non-negative integer of at most a year`
  }
  if (policy.equivocators !== undefined && (!Number.isSafeInteger(policy.equivocators) || policy.equivocators < 0)) return 'equivocators must be a non-negative integer'
  return null
}

/** An anchor policy with its defaults; null for one no anchor statement can satisfy (`'none'`, or a `SequencePolicy`, which certifies batches). */
export function resolveSettlement(policy: SettlementPolicy | { readonly kind: string } | undefined): ResolvedSettlement | null {
  const p: SettlementPolicy | { readonly kind: string } = policy ?? DEFAULT_SETTLEMENT
  if (p === 'none' || 'kind' in p) return null
  const problem = settlementPolicyProblem(p)
  if (problem !== null) throw new Error(`SETTLEMENT_POLICY_INVALID: ${problem}`)
  const named = (p.signers.keys ?? []).map(k => settlementKeyOf(k)!)
  return {
    roles: [...(p.signers.roles ?? [])],
    keys: named.map(k => principalOf(k.key)),
    weights: new Map(named.map(k => [principalOf(k.key), k.weight])),
    roleWeight: p.signers.roleWeight ?? 1,
    quorum: p.quorum ?? 'majority',
    slackMs: p.slackMs ?? DEFAULT_SETTLEMENT.slackMs,
    intervalMs: p.intervalMs ?? DEFAULT_SETTLEMENT.intervalMs,
    maxFutureSkewMs: p.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs,
    equivocators: p.equivocators ?? null,
  }
}

const SETTLEMENTS = new WeakMap<object, ResolvedSettlement>()

/**
 * The settlement of a finality binding a log has (`resolveSettlement`), worked out once for each
 * policy object. Whether a fact is final rests on it, so the policy is frozen first: other signers are
 * another object. What is remembered goes with the policy.
 */
export function settlementOf(binding: { readonly policy: SettlementPolicy | { readonly kind: string } }): ResolvedSettlement | null {
  const { policy } = binding
  if (policy === 'none' || 'kind' in policy) return null
  let settlement = SETTLEMENTS.get(policy)
  if (settlement === undefined) {
    for (const part of [policy, policy.signers, policy.signers?.roles, policy.signers?.keys, ...policy.signers?.keys ?? []]) Object.freeze(part)
    settlement = resolveSettlement(policy)!
    SETTLEMENTS.set(policy, Object.freeze(settlement))
  }
  return settlement
}

/** The whole keys a policy names, as it was given them: those of its roles stand in the authority. */
export const keysNamedBy = ({ policy }: Parameters<typeof settlementOf>[0]): readonly string[] =>
  policy === 'none' || 'kind' in policy ? [] : (policy.signers.keys ?? []).map(k => (typeof k === 'string' ? k : k.key))

/** The accepting weight `q` among signers weighing `w` in all (`refuseQuorumOf` vetoes refuse). */
export function quorumOf(quorum: SettlementQuorum, w: number): number {
  if (w <= 0) return 1
  if (quorum === 'all') return w
  if (quorum === 'any') return 1
  if (quorum === 'majority') return Math.floor(w / 2) + 1
  return Math.min(quorum, w)
}

/**
 * The equivocating weight `e` among signers weighing `w` that the policy tolerates: as declared,
 * else none (a notary and the default owners-and-admins policy; `committeePolicy` declares
 * `floor((W - 1) / 3)`). At most `q - 1`, so that a fact no signer listed can still be refused. With
 * none tolerated, one signer showing two replicas different chains can have them decide a fact two
 * ways (it is detected once both chains meet, and that signer's later statements are ignored).
 */
export function equivocatorsOf(policy: Pick<ResolvedSettlement, 'quorum' | 'equivocators'>, w: number): number {
  if (w <= 0) return 0
  const declared = policy.equivocators ?? 0
  return Math.max(0, Math.min(declared, quorumOf(policy.quorum, w) - 1))
}

/**
 * The refusal quorum among signers weighing `w`: `w - q + 1 + e`. An accepting quorum (`q`) and a
 * refusing one share weight at least `e + 1`, so signers weighing `e` cannot have two replicas decide
 * a fact two ways. It is also the weight that must be past a time's window for the cut to pass it.
 */
export function refuseQuorumOf(policy: Pick<ResolvedSettlement, 'quorum' | 'equivocators'>, w: number): number {
  return w - quorumOf(policy.quorum, w) + 1 + equivocatorsOf(policy, w)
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

/** What a signer signs: its statement with the list by root and length, so that the signature can be checked without the list. */
export interface AnchorHeader extends Omit<AnchorStatement, 'covers'> {
  /** The root of the list as a state tree (docs/STATE_TREE.md): a path of it shows one entry. */
  readonly covers: string
}

/** A listed entry as an item of that list: its id, then its author time (8 bytes, little-endian) unless hidden. */
function coverItem([id, t]: AnchorCover): Uint8Array {
  const item = new Uint8Array(t === null ? 32 : 40)
  item.set(hexToBytes(id))
  if (t !== null) new DataView(item.buffer).setBigUint64(32, BigInt(t), true)
  return item
}

const coverRoots = new WeakMap<readonly AnchorCover[], string>()
function coversRoot(covers: readonly AnchorCover[]): string {
  let root = coverRoots.get(covers)
  if (root === undefined) {
    const list = Tree.of(covers.map(coverItem))
    root = bytesToHex(list.root)
    list.release()
    coverRoots.set(covers, root)
  }
  return root
}

function headerBytes(h: Omit<AnchorHeader, 'v' | 'signature'>): Uint8Array {
  return concatBytes(utf8('chronolog/anchor/v2'), encodeKernelCbor([h.logId, h.domain, h.signer, h.seq, h.prev, h.atMs, h.covers]))
}
const statementBytes = (s: AnchorStatementBody): Uint8Array => headerBytes({ ...s, covers: coversRoot(s.covers) })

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
  perfCount('anchor.statement.hashed')
  return bytesToHex(sha256Sync(statementBytes(s)))
}

export function signAnchorStatement(signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }, body: Omit<AnchorStatementBody, 'signer'>): AnchorStatement {
  const full: AnchorStatementBody = { ...body, signer: bytesToHex(signer.publicKey), covers: [...body.covers].sort((a, b) => (a[0] < b[0] ? -1 : 1)) }
  const statement: AnchorStatement = { v: 1, ...full, signature: signMLDSA65Sync(signer.signingSeed, statementBytes(full), signer.publicKey) }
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
  } catch (error) {
    // This device could not tell: no verdict about the statement
    throwHostFault(error)
    return false
  }
}

/** The statement for whoever needs its signature and not its list. */
export function anchorHeader({ covers, ...s }: AnchorStatement): AnchorHeader {
  return { ...s, covers: coversRoot(covers) }
}

export function verifyAnchorHeader(h: AnchorHeader): boolean {
  if (typeof h.covers !== 'string' || !HASH.test(h.covers) || anchorStatementProblem({ ...h, covers: [] }) !== null) return false
  return verifyMLDSA65Sync(hexToBytes(h.signer), headerBytes(h), h.signature)
}

/** Shows that `statement` lists its entry number `index`. */
export function proveAnchorCover(statement: AnchorStatement, index: number): Uint8Array {
  const list = Tree.of(statement.covers.map(coverItem))
  try { return list.prove([index]) } finally { list.release() }
}

/** The entry a header lists as number `index`, by its proof; null when the proof shows none. */
export function anchorCoverAt(header: AnchorHeader, index: number, proof: Uint8Array): AnchorCover | null {
  try {
    const answer = checkTree(hexToBytes(header.covers), [index], proof)
    if (answer.found !== 'value' || !(answer.value instanceof Uint8Array)) return null
    const item = answer.value
    if (item.length !== 32 && item.length !== 40) return null
    return [bytesToHex(item.subarray(0, 32)), item.length === 32 ? null : Number(new DataView(item.buffer, item.byteOffset).getBigUint64(32, true))]
  } catch (error) {
    if (error instanceof WitnessError) return null
    throw error
  }
}

/** Two statements of one signer at one position: the proof that it equivocated. */
export interface AnchorEquivocation {
  readonly domain: string
  readonly signer: PrincipalId
  readonly seq: number
  readonly a: AnchorStatement
  readonly b: AnchorStatement
}

/**
 * Where a signer's chain starts on a device that started its domain from a checkpoint
 * (`LogCheckpointHeader.anchorHeads`, docs/FINALITY.md "Statements from a checkpoint"): the
 * signer's last statement at or before the checkpoint's cut, by position, time and hash, and the
 * listings its earlier statements made that the checkpoint does not settle (`carried`, ascending
 * by id, each the first listing of its id). A chain started there votes on every fact past the cut
 * as the whole chain does (`anchorHeadsAt`).
 */
export interface AnchorChainHead {
  readonly signer: PrincipalId
  readonly seq: number
  /** The time it is dated: where a device's own store has it. */
  readonly atMs: number
  readonly hash: string
  readonly carried: readonly AnchorCover[]
}

interface Chain {
  /** The seq of `statements[0]`: 0, or the head a checkpoint named. */
  readonly base: number
  /** The head a checkpoint named, until its statement is held. */
  head: AnchorChainHead | null
  /** Listings before `base`, counted as the first statement's (`AnchorChainHead.carried`). */
  readonly carried: readonly AnchorCover[]
  /** Statements seq base..base+n-1, verified and linked. */
  readonly statements: AnchorStatement[]
  readonly hashes: string[]
  /** First position (seq - base) listing each id, with the listed time. */
  readonly listed: Map<string, { readonly seq: number; readonly t: number | null }>
  /** Statements past a gap, by seq, until their predecessors arrive. */
  readonly waiting: Map<number, AnchorStatement>
  /** Set when the signer equivocated: its statements from this position (seq - base) on are ignored. */
  forkedAt: number | null
}

/** A listing in a chain's first statement: the carried listings, then the statement's own not carried. */
function firstCovers(carried: readonly AnchorCover[], covers: readonly AnchorCover[]): readonly AnchorCover[] {
  if (carried.length === 0) return covers
  const ids = new Set(carried.map(c => c[0]))
  return [...carried, ...covers.filter(c => !ids.has(c[0]))].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
}

export type AnchorAddResult = 'added' | 'known' | 'waiting' | 'equivocation' | 'invalid'

/** The statements one replica holds for one domain, chained per signer. A statement brings its signer's key; here it goes by the key's id. */
export class AnchorBook {
  readonly logId: string
  readonly domain: string
  readonly #chains = new Map<PrincipalId, Chain>()
  readonly #equivocations: AnchorEquivocation[] = []
  /** Every statement held, by its hash. */
  readonly #held = new Map<string, AnchorStatement>()
  /** The hashes of those held, numbered in the order taken: a reader goes on from where it was (`heldSince`). */
  #taken: { readonly at: number; readonly hash: string }[] = []
  #takenAt = 0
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
  signers(): PrincipalId[] { return [...this.#chains.keys()] }

  #chain(signer: PrincipalId): Chain {
    let c = this.#chains.get(signer)
    if (c === undefined) this.#chains.set(signer, c = { base: 0, head: null, carried: [], statements: [], hashes: [], listed: new Map(), waiting: new Map(), forkedAt: null })
    return c
  }

  /**
   * Start `head.signer`'s chain at the statement a checkpoint names: statements before it are
   * behind the checkpoint and taken as known, the named statement links with no predecessor and
   * any other statement at its position is refused. False (nothing changes) when the book holds a
   * chain for the signer already: it goes on from there.
   */
  startAt(head: AnchorChainHead): boolean {
    if (this.#chains.has(head.signer) || !Number.isSafeInteger(head.seq) || head.seq < 0) return false
    this.#chains.set(head.signer, { base: head.seq, head, carried: head.carried, statements: [], hashes: [], listed: new Map(), waiting: new Map(), forkedAt: null })
    return true
  }

  /** Whether `s` is behind the head its signer's chain started at (nothing here reads it). */
  behind(s: AnchorStatement): boolean {
    const c = this.#chains.get(principalOf(s.signer))
    return c !== undefined && s.seq < c.base
  }

  /** Where each signer's chain starts (its first statement's seq), the listings carried into it, and its statements. */
  chainsFrom(): { readonly signer: PrincipalId; readonly base: number; readonly carried: readonly AnchorCover[]; readonly statements: readonly AnchorStatement[]; readonly hashes: readonly string[]; readonly forked: boolean }[] {
    return [...this.#chains].map(([signer, c]) => ({ signer, base: c.base, carried: c.carried, statements: c.statements, hashes: c.hashes, forked: c.forkedAt !== null }))
  }

  /**
   * Take a statement: verified, linked to its predecessor (held until it arrives), equivocation
   * recorded. A copy of a statement held (same body, same signature bytes) is 'known' without
   * checking its signature again; anything that changes the book is verified first, unless
   * `signatureChecked` (this device's own store, which holds only statements it verified).
   */
  add(s: AnchorStatement, signatureChecked = false): AnchorAddResult {
    if (s === null || typeof s !== 'object' || s.logId !== this.logId || s.domain !== this.domain || anchorStatementProblem(s) !== null) return 'invalid'
    const signer = principalOf(s.signer), known = this.#chains.get(signer)
    // Behind the checkpoint this chain starts from: it decides nothing here
    if (known !== undefined && s.seq < known.base) return 'known'
    const hash = anchorStatementHash(s)
    const at = s.seq - (known?.base ?? 0)
    const copy = known === undefined ? undefined : at < known.statements.length ? known.statements[at] : known.waiting.get(s.seq)
    if (copy !== undefined && equalBytes(copy.signature, s.signature) && this.#held.get(hash) === copy) return 'known'
    // The head a checkpoint named is that statement alone
    if (known?.head != null && s.seq === known.base && hash !== known.head.hash) return 'invalid'
    if (!signatureChecked && !verifyAnchorStatement(s)) return 'invalid'
    const c = this.#chain(signer)
    const held = c.waiting.get(s.seq)
    if (at < c.statements.length) {
      if (c.hashes[at] === hash) return 'known'
      this.#fork(c, at, c.statements[at]!, s)
      return 'equivocation'
    }
    if (at > c.statements.length) {
      if (held !== undefined) {
        if (this.#held.get(hash) === held) return 'known'
        this.#fork(c, s.seq, held, s)
        return 'equivocation'
      }
      if (c.waiting.size >= 4096) return 'invalid'
      c.waiting.set(s.seq, s)
      this.#hold(hash, s)
      return 'waiting'
    }
    const result = this.#append(c, s, hash)
    if (result !== 'added') return result
    for (let next = c.waiting.get(c.base + c.statements.length); next !== undefined; next = c.waiting.get(c.base + c.statements.length)) {
      c.waiting.delete(next.seq)
      const nextHash = anchorStatementHash(next)
      if (this.#append(c, next, nextHash) !== 'added') { this.#drop([nextHash]); break }
    }
    return 'added'
  }

  #hold(hash: string, s: AnchorStatement): void {
    if (this.#held.has(hash)) return
    this.#held.set(hash, s)
    this.#taken.push({ at: ++this.#takenAt, hash })
  }

  #drop(hashes: Iterable<string>): void {
    for (const hash of hashes) this.#held.delete(hash)
    this.#taken = this.#taken.filter(t => this.#held.has(t.hash))
  }

  /** Link `s` at the chain's next position (`s.seq - c.base`); the first statement of a chain started at a head has no predecessor here. */
  #append(c: Chain, s: AnchorStatement, hash: string): AnchorAddResult {
    const prev = c.statements.at(-1)
    const at = c.statements.length
    if (prev !== undefined && s.prev !== c.hashes.at(-1)) {
      // Signed over a different predecessor: the signer signed two statements at seq - 1
      this.#fork(c, at - 1, prev, s)
      return 'equivocation'
    }
    // A chain whose clock runs backwards cannot be extended (its signer is faulty)
    if (prev !== undefined && s.atMs < prev.atMs) return 'invalid'
    const covers = at === 0 ? firstCovers(c.carried, s.covers) : s.covers
    c.statements.push(s)
    c.hashes.push(hash)
    this.#hold(hash, s)
    if (at === 0) c.head = null
    for (const [id, t] of covers) if (!c.listed.has(id)) c.listed.set(id, { seq: at, t })
    this.#version++
    // The verifier counts positions from the chain's start: the same votes as from seq 0 (`anchorHeadsAt`)
    this.#onEvidence?.({ kind: 'statement', signer: principalOf(s.signer), seq: at, atMs: s.atMs, covers })
    return 'added'
  }

  /** The signer forked at position `at` (seq - base). */
  #fork(c: Chain, at: number, a: AnchorStatement, b: AnchorStatement): void {
    const before = c.forkedAt, signer = principalOf(a.signer)
    c.forkedAt = Math.min(at, c.forkedAt ?? at)
    if (c.forkedAt !== before) this.#onEvidence?.({ kind: 'fork', signer, seq: c.forkedAt })
    const seq = c.base + at
    if (this.#equivocations.some(e => e.signer === signer && e.seq === seq)) return
    this.#equivocations.push({ domain: this.domain, signer, seq, a, b })
    this.#version++
  }

  /** The usable part of a signer's chain (up to an equivocation). */
  #usable(signer: PrincipalId): { readonly c: Chain; readonly length: number } | null {
    const c = this.#chains.get(signer)
    if (c === undefined) return null
    return { c, length: c.forkedAt === null ? c.statements.length : Math.min(c.forkedAt, c.statements.length) }
  }

  /**
   * Start `head.signer`'s chain again at `head`, for a later checkpoint replacing the one it started
   * from: what it holds from the head on is linked again, nothing before it is kept. A forked chain
   * stays as it is (no head names one). False when it stays.
   */
  restartAt(head: AnchorChainHead): boolean {
    const old = this.#chains.get(head.signer)
    if (old !== undefined && old.forkedAt !== null) return false
    this.#chains.delete(head.signer)
    if (old !== undefined) this.#drop([...old.hashes, ...[...old.waiting.values()].map(anchorStatementHash)])
    this.startAt(head)
    if (old !== undefined) for (const s of [...old.statements, ...old.waiting.values()]) if (s.seq >= head.seq) this.add(s, true)
    return true
  }

  /** Every statement held (linked ones, then those waiting on a gap), for storage and peers. */
  statements(): AnchorStatement[] {
    const out: AnchorStatement[] = []
    for (const c of this.#chains.values()) out.push(...c.statements, ...c.waiting.values())
    return out
  }

  /** Whether a statement held waits for one before it. */
  hasGap(): boolean { return [...this.#chains.values()].some(c => c.waiting.size > 0) }

  /**
   * How many statements dated after `afterMs` and at or before `throughMs` a checkpoint at
   * `throughMs` leaves behind (`anchorHeadsAt`; a forked chain is read whole), counted up to `limit`.
   */
  countBetween(afterMs: number, throughMs: number, limit: number): number {
    let n = 0
    for (const c of this.#chains.values()) {
      if (c.forkedAt !== null) continue
      for (let i = c.statements.length - 1; i >= 0 && n < limit && c.statements[i]!.atMs > afterMs; i--) if (c.statements[i]!.atMs <= throughMs) n++
    }
    return n
  }

  /** Every statement held, by its hash (`anchorStatementHash`). */
  held(): ReadonlyMap<string, AnchorStatement> { return this.#held }

  /** The hashes of statements held that were taken after `at` (0: all), in that order, and the `at` to go on from. */
  heldSince(at: number): { readonly hashes: readonly string[]; readonly at: number } {
    let from = this.#taken.length
    while (from > 0 && this.#taken[from - 1]!.at > at) from--
    return { hashes: this.#taken.slice(from).map(t => t.hash), at: this.#takenAt }
  }

  /** The signer's last usable statement. */
  tip(signer: PrincipalId): { readonly seq: number; readonly hash: string; readonly atMs: number } | undefined {
    const u = this.#usable(signer)
    if (u === null || u.length === 0) return undefined
    const s = u.c.statements[u.length - 1]!
    return { seq: s.seq, hash: u.c.hashes[u.length - 1]!, atMs: s.atMs }
  }

  /** The time of the signer's last usable statement, or -Infinity. */
  latestAtMs(signer: PrincipalId): number {
    return this.tip(signer)?.atMs ?? Number.NEGATIVE_INFINITY
  }

  /** The newest statement time any signer holds here (authors clamp their clocks above it). */
  newestAtMs(): number {
    let best = Number.NEGATIVE_INFINITY
    for (const signer of this.#chains.keys()) best = Math.max(best, this.latestAtMs(signer))
    return best
  }

  /** Whether `signer` listed any of `aliases` in its usable chain. */
  listedBy(signer: PrincipalId, aliases: readonly string[]): boolean {
    const u = this.#usable(signer)
    if (u === null) return false
    return aliases.some(id => { const at = u.c.listed.get(id); return at !== undefined && at.seq < u.length })
  }

  /**
   * `signer`'s vote on a fact with author time `t` known by `aliases`: `accept` when it listed it
   * (with a matching time) no later than its first statement dated `t + slackMs`, `veto` when that
   * statement exists and it had not, else null.
   */
  vote(signer: PrincipalId, aliases: readonly string[], t: number, slackMs: number): 'accept' | 'veto' | null {
    const u = this.#usable(signer)
    if (u === null || u.length === 0) return null
    let cover = Number.POSITIVE_INFINITY
    for (const id of aliases) {
      const at = u.c.listed.get(id)
      if (at !== undefined && at.seq < u.length && (at.t === null || at.t === t)) cover = Math.min(cover, at.seq)
    }
    const deadline = this.#deadline(u.c, u.length, t + slackMs)
    if (deadline === null) return cover < Number.POSITIVE_INFINITY ? 'accept' : null
    return cover <= deadline ? 'accept' : 'veto'
  }

  /**
   * Through which author time `signer` vetoes `id` whatever time it carries: up to its last window
   * if it never listed `id` (-Infinity with no statement), else up to the window its statement
   * before the listing closed (a listing counts only from the first statement past a window).
   */
  vetoesThrough(signer: PrincipalId, id: string, slackMs: number): number {
    const u = this.#usable(signer)
    if (u === null || u.length === 0) return Number.NEGATIVE_INFINITY
    const at = u.c.listed.get(id)
    const before = at !== undefined && at.seq < u.length ? at.seq - 1 : u.length - 1
    return before < 0 ? Number.NEGATIVE_INFINITY : u.c.statements[before]!.atMs - slackMs
  }

  /** The first usable seq with `atMs >= at` (statements' times never decrease), or null. */
  #deadline(c: Chain, length: number, at: number): number | null {
    let lo = 0, hi = length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (c.statements[mid]!.atMs >= at) hi = mid
      else lo = mid + 1
    }
    return lo < length ? lo : null
  }

  /** The times usable chains list `id` at, each with the signers that name it (a hidden time names none). */
  listedAt(id: string): ReadonlyMap<number, readonly PrincipalId[]> {
    const out = new Map<number, PrincipalId[]>()
    for (const signer of this.#chains.keys()) {
      const u = this.#usable(signer)!, at = u.c.listed.get(id)
      if (at !== undefined && at.seq < u.length && at.t !== null) out.set(at.t, [...out.get(at.t) ?? [], signer])
    }
    return out
  }

  /** Every id any usable chain lists, with the times listed for it. */
  listed(): Map<string, Set<number | null>> {
    const out = new Map<string, Set<number | null>>()
    for (const signer of this.#chains.keys()) {
      const u = this.#usable(signer)!
      for (const [id, at] of u.c.listed) {
        if (at.seq >= u.length) continue
        let times = out.get(id)
        if (times === undefined) out.set(id, times = new Set())
        times.add(at.t)
      }
    }
    return out
  }

  /**
   * What the finality verifier is fed (docs/SOVEREIGN_DOMAINS.md §3): every linked statement in seq
   * order per signer, then each signer's fork position. A verifier fed this evidence holds the same
   * state as one fed it statement by statement through `onEvidence`.
   */
  evidence(): AnchorEvidence[] {
    const out: AnchorEvidence[] = []
    for (const [signer, c] of this.#chains) {
      c.statements.forEach((st, at) => out.push({ kind: 'statement', signer, seq: at, atMs: st.atMs, covers: at === 0 ? firstCovers(c.carried, st.covers) : st.covers }))
    }
    for (const [signer, c] of this.#chains) if (c.forkedAt !== null) out.push({ kind: 'fork', signer, seq: c.forkedAt })
    return out
  }
}

/** Most carried listings one head names: past it the signer's chain is read from its start. */
export const MAX_CARRIED_LISTINGS = 2048

/**
 * The chain heads a checkpoint through `floor` names (docs/FINALITY.md "Statements from a
 * checkpoint"): per signer whose chain `book` holds unforked, its last statement dated at or before
 * `floor`, with every first listing of an id before it that `placedAt` does not settle (an id it
 * does not know as a fact dated at or before `floor`). A chain started there, those listings
 * counted as its first statement's, gives every fact past `floor` the vote the whole chain gives:
 * - no statement before the head is dated past `floor`, so none is a fact's deadline (its first
 *   statement dated `t + slackMs`, `t > floor`), and the head itself is held;
 * - a listing before the head of a fact past `floor` is carried, so it counts before the deadline
 *   as it did, at its first listed time;
 * - a listing dropped is of a fact at or before `floor`, which the checkpoint settled: the reader
 *   never holds it, and a listing time at or before `floor` blocks nothing there.
 * The quiet bound a listing gives (`vetoesThrough`) stays at or below `floor` either way, and a
 * reader's floor lifts it to `floor`. A signer whose chain is forked, or that signed nothing by
 * `floor`, is not named (its chain is read whole).
 */
export function anchorHeadsAt(book: AnchorBook, floor: number, placedAt: (id: string) => number | undefined): AnchorChainHead[] {
  const out: AnchorChainHead[] = []
  for (const c of book.chainsFrom()) {
    if (c.forked) continue
    let at = -1
    while (at + 1 < c.statements.length && c.statements[at + 1]!.atMs <= floor) at++
    if (at < 0) continue
    const first = new Map<string, number | null>()
    const note = (covers: readonly AnchorCover[]) => { for (const [id, t] of covers) if (!first.has(id)) first.set(id, t) }
    note(c.carried)
    for (let i = 0; i < at; i++) note(c.statements[i]!.covers)
    const carried: AnchorCover[] = []
    for (const [id, t] of first) {
      const placed = placedAt(id)
      if (placed === undefined || placed > floor) carried.push([id, t])
    }
    if (carried.length > MAX_CARRIED_LISTINGS) continue
    carried.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    out.push({ signer: c.signer, seq: c.base + at, atMs: c.statements[at]!.atMs, hash: c.hashes[at]!, carried })
  }
  return out.sort((a, b) => (a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : 0))
}

/** The most ids a checkpoint names settled past its heads (`settledTailAt`). */
export const MAX_SETTLED_TAIL = 4096

/**
 * The ids of facts at or before a checkpoint's cut that a signer named in `heads` lists in its head
 * or may still list after it (docs/FINALITY.md "Statements from a checkpoint"), every alias of each.
 * A signer lists a fact only while its last statement is dated before `t + slackMs`, so after its
 * head only a fact dated past the head's time less `slackMs`, and only one it had not listed by its
 * head; a reader holds the head itself, so what the head lists counts as listed after the cut. A
 * reader that starts from the checkpoint holds none of them, so such a listing (a hidden time
 * blocks the cut until a refusal quorum vetoes it, and the lister's own refusal may be needed)
 * would hold its cut where a replica holding the fact passes it: the reader takes these ids as
 * decided. `placed` are the facts the checkpoint settles whose listings hide their time. Null when
 * there are more than `MAX_SETTLED_TAIL`.
 */
export function settledTailAt(book: AnchorBook, heads: readonly AnchorChainHead[], slackMs: number, placed: Iterable<{ readonly aliases: readonly string[]; readonly t: number }>): string[] | null {
  const chains = new Map(book.chainsFrom().map(c => [c.signer, c]))
  const named: { readonly from: number; readonly listed: ReadonlySet<string>; readonly atHead: ReadonlySet<string> }[] = []
  for (const h of heads) {
    const c = chains.get(h.signer)
    const at = c === undefined ? -1 : h.seq - c.base
    if (c === undefined || at < 0 || at >= c.statements.length) continue
    const listed = new Set<string>(c.carried.map(([id]) => id))
    for (let i = 0; i <= at; i++) for (const [id] of c.statements[i]!.covers) listed.add(id)
    named.push({ from: c.statements[at]!.atMs - slackMs, listed, atHead: new Set(c.statements[at]!.covers.map(([id]) => id)) })
  }
  const out = new Set<string>()
  for (const f of placed) {
    // Listed by the head itself (a reader holds the head), or listable after it
    if (!named.some(n => f.aliases.some(a => n.atHead.has(a)) || (f.t > n.from && !f.aliases.some(a => n.listed.has(a))))) continue
    for (const a of f.aliases) out.add(a)
    if (out.size > MAX_SETTLED_TAIL) return null
  }
  return [...out].sort()
}

/** Whether `ids` is a well-formed `LogCheckpointHeader.settled`: sorted, distinct ids, at most `MAX_SETTLED_TAIL`. */
export function validSettledTail(ids: unknown): ids is readonly string[] {
  if (!Array.isArray(ids) || ids.length > MAX_SETTLED_TAIL) return false
  let last = ''
  for (const id of ids as unknown[]) {
    if (typeof id !== 'string' || !HASH.test(id) || id <= last) return false
    last = id
  }
  return true
}

/** Whether `heads` is a well-formed `LogCheckpointHeader.anchorHeads` (signers distinct). */
export function validAnchorHeads(heads: unknown): heads is readonly AnchorChainHead[] {
  if (!Array.isArray(heads) || heads.length > 256) return false
  const signers = new Set<string>()
  for (const h of heads as unknown[]) {
    if (h === null || typeof h !== 'object') return false
    const { signer, seq, atMs, hash, carried } = h as Partial<AnchorChainHead>
    if (!isPrincipalId(signer) || signers.has(signer) || !Number.isSafeInteger(seq) || seq! < 0 || !Number.isSafeInteger(atMs) || atMs! < 0 || typeof hash !== 'string' || !HASH.test(hash)) return false
    if (!Array.isArray(carried) || carried.length > MAX_CARRIED_LISTINGS) return false
    let last = ''
    for (const c of carried as unknown[]) {
      if (!Array.isArray(c) || c.length !== 2 || typeof c[0] !== 'string' || !HASH.test(c[0]) || c[0] <= last) return false
      if (c[1] !== null && (!Number.isSafeInteger(c[1]) || (c[1] as number) < 0)) return false
      last = c[0]
    }
    signers.add(signer)
  }
  return true
}

// --- The anchor-quorum verifier: its state, its rules and the final cut ---

/**
 * One item of anchor evidence a finality verifier absorbs (docs/SOVEREIGN_DOMAINS.md §3): a
 * statement linked to its signer's chain (signature and link checked by `AnchorBook`), or the seq
 * from which a signer's chain is forked (its two statements there prove it equivocated).
 */
export type AnchorEvidence =
  | { readonly kind: 'statement'; readonly signer: PrincipalId; readonly seq: number; readonly atMs: number; readonly covers: readonly AnchorCover[] }
  | { readonly kind: 'fork'; readonly signer: PrincipalId; readonly seq: number }

interface VoteChain {
  readonly atMs: number[]
  readonly covers: (readonly AnchorCover[])[]
  /** First seq listing each id, with the listed time. */
  readonly listed: Map<string, { readonly seq: number; readonly t: number | null }>
  forkedAt: number | null
}

/**
 * The anchor-quorum verifier's state: per signer the chain of statement times and listings it was
 * fed, its fork position, and the final cut it last decided (the verifier's cut ratchets on it).
 * It answers `decideDomain` as an `AnchorBook` does, from the evidence alone. The pinned program
 * (`rust/finality-verifiers`) keeps the same state in bytes; `encodeAnchorQuorumState` writes both.
 */
export class AnchorChains {
  readonly #chains = new Map<PrincipalId, VoteChain>()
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
  signers(): PrincipalId[] { return [...this.#chains.keys()].sort() }

  /** A signer's chain as fed: statement times and listings in seq order, and its fork position. */
  chain(signer: PrincipalId): { readonly atMs: readonly number[]; readonly covers: readonly (readonly AnchorCover[])[]; readonly forkedAt: number | null } | undefined {
    return this.#chains.get(signer)
  }

  #usable(signer: PrincipalId): number {
    const c = this.#chains.get(signer)
    if (c === undefined) return 0
    return c.forkedAt === null ? c.atMs.length : Math.min(c.forkedAt, c.atMs.length)
  }

  /** The time of the signer's last usable statement, or -Infinity. */
  latestAtMs(signer: PrincipalId): number {
    const length = this.#usable(signer)
    return length === 0 ? Number.NEGATIVE_INFINITY : this.#chains.get(signer)!.atMs[length - 1]!
  }

  /**
   * `signer`'s vote on a fact with author time `t` known by `aliases`: `accept` when it listed it
   * (with a matching time) no later than its first statement dated `t + slackMs`, `veto` when that
   * statement exists and it had not, else null.
   */
  vote(signer: PrincipalId, aliases: readonly string[], t: number, slackMs: number): 'accept' | 'veto' | null {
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
    return deadline >= cover ? 'accept' : 'veto'
  }

  /** As `AnchorBook.vetoesThrough`, over the chain as fed. */
  vetoesThrough(signer: PrincipalId, id: string, slackMs: number): number {
    const length = this.#usable(signer)
    if (length === 0) return Number.NEGATIVE_INFINITY
    const c = this.#chains.get(signer)!
    const at = c.listed.get(id)
    const before = at !== undefined && at.seq < length ? at.seq - 1 : length - 1
    return before < 0 ? Number.NEGATIVE_INFINITY : c.atMs[before]! - slackMs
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

/** What `decideDomain` reads of the statements: an `AnchorBook`, or the verifier's `AnchorChains`. */
export type AnchorVotes = Pick<AnchorBook, 'latestAtMs' | 'vote' | 'listed' | 'vetoesThrough'>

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

// --- Decisions and the final cut ---

/**
 * For an entry listed with a hidden time: through which time it is refused whatever its time, so a
 * listing of it holds the cut only after that. Per signer segment, a time is refused once the
 * refusal quorum vetoes it (`AnchorBook.vetoesThrough`); times at or before a checkpoint floor and
 * before the genesis block nothing either.
 */
function hiddenRefusedThrough(input: Parameters<typeof decideDomain>[0], slack: number): (id: string) => number {
  const { book, policy, segments } = input
  const free = Math.max(input.floor ?? Number.NEGATIVE_INFINITY, (input.genesisMs ?? Number.NEGATIVE_INFINITY) - 1)
  return id => {
    let through = Number.NEGATIVE_INFINITY
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i]!
      const end = i + 1 < segments.length ? segments[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
      const w = segmentWeight(seg)
      const bound = w === 0 ? Number.NEGATIVE_INFINITY : weightedAt(seg, s => book.vetoesThrough(s, id, slack), refuseQuorumOf(policy, w))
      if (Math.max(bound, free) < end) { through = Math.max(bound, seg.from - 1); break }
      through = end
    }
    return Math.max(through, free)
  }
}

/** A fact a replica holds: its id, every id it is known by (inner id, envelope ids) and its author time. */
export interface HeldFact {
  readonly id: string
  readonly aliases: readonly string[]
  readonly t: number
}

/** The signers for author times from `from` (inclusive) until the next segment. */
export interface SignerSegment<Id extends string = PrincipalId> {
  readonly from: number
  readonly signers: readonly Id[]
  /** Each signer's weight, in `signers` order (positive integers); absent, each weighs 1. */
  readonly weights?: readonly number[]
  /** The weight that may lie among these signers, where it follows from more than the policy (members present: a share of all enrolled, `presentSegments`). */
  readonly liars?: number
  /**
   * Those of `signers` whose votes no longer count (stopped, for a stolen key say). They still weigh
   * in what a fact needs, so nobody comes to decide alone by stopping others.
   */
  readonly stopped?: readonly string[]
}

/** The weight a vote of the `i`-th signer of `seg` has. */
export function voteWeight(seg: SignerSegment<string>, i: number): number {
  return seg.stopped?.includes(seg.signers[i]!) === true ? 0 : signerWeight(seg, i)
}

/** `segments` with each of `stops` in force from its time on, until its end if it has one. */
export function withStops<Id extends string>(segments: readonly SignerSegment<Id>[], stops: readonly { readonly signer: string; readonly fromMs: number; readonly untilMs?: number }[]): SignerSegment<Id>[] {
  const edges = [...new Set(stops.flatMap(s => s.untilMs === undefined ? [s.fromMs] : [s.fromMs, s.untilMs]))].sort((a, b) => a - b)
  return segments.flatMap((seg, i) => {
    const end = segments[i + 1]?.from ?? Number.POSITIVE_INFINITY
    return [seg.from, ...edges.filter(t => t > seg.from && t < end)].map(from => {
      const out = seg.signers.filter(k => stops.some(s => s.signer === k && s.fromMs <= from && from < (s.untilMs ?? Number.POSITIVE_INFINITY)))
      return out.length === 0 ? { ...seg, from } : { ...seg, from, stopped: out }
    })
  })
}

/** A segment of `signers` (sorted), weighed as `policy` says. */
export function withWeights(from: number, signers: readonly PrincipalId[], policy: Pick<ResolvedSettlement, 'weights' | 'roleWeight'>): SignerSegment {
  const w = signers.map(s => policy.weights.get(s) ?? policy.roleWeight)
  return w.every(x => x === 1) ? { from, signers } : { from, signers, weights: w }
}

/** The one segment of a policy that names keys only (its signers never change). */
export function staticSignerSegments(policy: Pick<ResolvedSettlement, 'keys' | 'weights' | 'roleWeight'>): SignerSegment[] {
  return [withWeights(Number.NEGATIVE_INFINITY, [...policy.keys].sort(), policy)]
}

/** The weight of the `i`-th signer of `seg`. */
export function signerWeight(seg: SignerSegment<string>, i: number): number {
  return seg.weights?.[i] ?? 1
}

/** What a segment's signers weigh together (`W`). */
export function segmentWeight(seg: SignerSegment<string>): number {
  if (seg.weights === undefined) return seg.signers.length
  let w = 0
  for (let i = 0; i < seg.signers.length; i++) w += signerWeight(seg, i)
  return w
}

/**
 * The greatest value `v` such that the signers of `seg` with `valueOf(signer) >= v` weigh at least
 * `need` (the `need`-th largest value, counted by weight); -Infinity when they never do.
 */
function weightedAt(seg: SignerSegment, valueOf: (signer: PrincipalId) => number, need: number): number {
  const ranked = seg.signers.map((s, i) => [valueOf(s), signerWeight(seg, i)] as const).sort((a, b) => b[0] - a[0])
  let w = 0
  for (const [value, weight] of ranked) {
    w += weight
    if (w >= need) return value
  }
  return Number.NEGATIVE_INFINITY
}

export type FactDecision = 'accepted' | 'refused' | 'undecided'

export interface DomainDecisions {
  readonly decisions: ReadonlyMap<string, FactDecision>
  /** The domain is final through this author time; null while nothing is. */
  readonly finalThroughMs: number | null
  /** Signers whose statements would move the cut now. */
  readonly waitingOn: readonly PrincipalId[]
}

/**
 * Decide each held fact and the domain's final cut.
 *
 * `segments` give the signer set for each author time (sorted by `from`, the first from -Infinity),
 * valid only for times `<= signersKnownThrough` (an application domain's sets come from the
 * authority domain's final cut; static key sets are valid for every time). With `selfDetermined`
 * (the authority domain, whose signer sets come from its own earlier facts), a fact is decided only
 * when every time before it is already final. `ceiling` bounds the cut (the authority domain's
 * final cut, for an application domain).
 */
export function decideDomain(input: {
  readonly book: AnchorVotes
  readonly policy: Pick<ResolvedSettlement, 'quorum' | 'slackMs' | 'equivocators'>
  readonly facts: readonly HeldFact[]
  readonly segments: readonly SignerSegment[]
  readonly signersKnownThrough: number
  readonly selfDetermined?: boolean
  readonly ceiling?: number
  /** Facts at or before this time are covered by a checkpoint and not held: their listings don't block */
  readonly floor?: number
  /**
   * Ids (aliases) of facts this replica holds but decided itself, outside `facts` (refused as past
   * the guest limits, log-guest-quota.ts): a signer listing one doesn't block the cut, so a fact
   * the service admitted before an earlier-authored one reached it never stalls finality.
   */
  readonly decidedElsewhere?: ReadonlySet<string>
  /**
   * The genesis time (`DomainLogGenesis.createdAtMs`): a fact authored before it is refused
   * (`before_genesis`) whatever its votes, the same on every replica, and a listing of one blocks nothing
   */
  readonly genesisMs?: number
}): DomainDecisions {
  const { book, policy, segments } = input
  const slack = policy.slackMs
  const facts = [...input.facts].sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const segmentAt = (t: number): SignerSegment | null => {
    if (t > input.signersKnownThrough) return null
    let found: SignerSegment | null = null
    for (const s of segments) { if (s.from <= t) found = s; else break }
    return found
  }
  // Each segment's sealed bound: through which time signers weighing the refusal quorum closed their windows
  const sealedBound = (seg: SignerSegment): number => {
    const w = segmentWeight(seg)
    if (w === 0) return Number.NEGATIVE_INFINITY
    return weightedAt(seg, s => book.latestAtMs(s), refuseQuorumOf(policy, w)) - slack
  }
  // The cut condition (ii): every time up to it is sealed by signers of its segment weighing the refusal quorum
  let sealedThrough = Math.min(input.ceiling ?? Number.POSITIVE_INFINITY, input.signersKnownThrough)
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!
    if (seg.from > sealedThrough) break
    const bound = sealedBound(seg)
    const end = i + 1 < segments.length ? segments[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
    if (bound < end) { sealedThrough = Math.min(sealedThrough, Math.max(bound, seg.from - 1)); break }
  }

  // The weight accepting and vetoing: each signer of the segment counts once, with its weight
  const tally = (seg: SignerSegment, aliases: readonly string[], t: number) => {
    let accepts = 0, vetoes = 0
    for (let i = 0; i < seg.signers.length; i++) {
      const vote = book.vote(seg.signers[i]!, aliases, t, slack)
      if (vote === 'accept') accepts += signerWeight(seg, i)
      else if (vote === 'veto') vetoes += signerWeight(seg, i)
    }
    return { accepts, vetoes }
  }
  const decisions = new Map<string, FactDecision>()
  let cut = sealedThrough
  let prefixDecided = true
  const beforeGenesis = (t: number) => input.genesisMs !== undefined && t < input.genesisMs
  for (const f of facts) {
    if (beforeGenesis(f.t)) { decisions.set(f.id, 'refused'); continue }
    let decision: FactDecision = 'undecided'
    const seg = segmentAt(f.t)
    const determined = seg !== null && (!input.selfDetermined || (prefixDecided && f.t - 1 <= sealedThrough))
    if (determined) {
      const w = segmentWeight(seg)
      const { accepts, vetoes } = tally(seg, f.aliases, f.t)
      if (w > 0 && accepts >= quorumOf(policy.quorum, w)) decision = 'accepted'
      else if (w > 0 && vetoes >= refuseQuorumOf(policy, w)) decision = 'refused'
    }
    decisions.set(f.id, decision)
    if (decision === 'undecided') {
      if (prefixDecided) cut = Math.min(cut, f.t - 1)
      prefixDecided = false
    }
  }
  // A listed entry this replica does not hold blocks the cut at its listed time until it is
  // fetched, unless it is refused already: a refused fact never folds, so a late listing of one (a
  // minority signer's, after the others' windows closed) moves nothing, and the cut never goes back
  const held = new Set(facts.flatMap(f => f.aliases))
  const refusedThrough = hiddenRefusedThrough(input, slack)
  for (const [id, times] of book.listed()) {
    if (held.has(id) || input.decidedElsewhere?.has(id) === true) continue
    for (const t of times) {
      if (t === null) {
        // A hidden time: it blocks the cut after the times at which it is refused whatever it is
        cut = Math.min(cut, refusedThrough(id))
        continue
      }
      if (input.floor !== undefined && t <= input.floor) continue
      if (beforeGenesis(t)) continue
      const seg = segmentAt(t)
      if (seg !== null && seg.signers.length > 0 && tally(seg, [id], t).vetoes >= refuseQuorumOf(policy, segmentWeight(seg))) continue
      cut = Math.min(cut, t - 1)
    }
  }
  const finalThroughMs = Number.isFinite(cut) ? cut : null
  // Who would move the cut: signers of the segment at the cut whose windows lag
  const waitingOn: PrincipalId[] = []
  const next = segmentAt(finalThroughMs === null ? Number.NEGATIVE_INFINITY : finalThroughMs + 1) ?? segments.at(-1)
  if (next !== undefined) {
    const target = (finalThroughMs ?? (facts[0]?.t ?? 0) - 1) + 1 + slack
    for (const s of next.signers) if (!(book.latestAtMs(s) >= target)) waitingOn.push(s)
  }
  return { decisions, finalThroughMs: finalThroughMs === null ? null : finalThroughMs, waitingOn }
}
