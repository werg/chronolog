import { FoldCommitment, TopicState, TopicPage, TopicPageMiss, topicDigest, registerTopicMirror } from './topic-state.js'
import { bytesToHex, encodeCanonicalCbor, hashDomainSync, hexToBytes, principalIdHexSync, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { computeFactId, computeIntentId, importedFactOf, type FactLabel, type SignedFact } from './codec.js'
import type { DurableContinuation } from './contracts.js'
import {
  DEFAULT_COST_SCHEDULE,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
  ZERO_USAGE,
  type CostSchedule,
  type UsageVector,
} from './fuel.js'

/**
 * One domain's execution commitment, the nine-slot array of chronolog-ledger spec 02 §2.3. Each
 * root is 32 bytes, or null for an empty register.
 */
export interface DomainHeader {
  readonly logId: Uint8Array
  readonly domainId: string
  readonly paramsRoot: Uint8Array | null
  readonly topicsRoot: Uint8Array | null
  readonly prefixBindingsRoot: Uint8Array | null
  readonly headsRoot: Uint8Array | null
  readonly sealsRoot: Uint8Array | null
  readonly requestRoot: Uint8Array | null
  readonly receiptsRoot: Uint8Array | null
}

const MAX_DOMAIN_ID_BYTES = 256
const DOMAIN_HEADER_ROOTS = ['paramsRoot', 'topicsRoot', 'prefixBindingsRoot', 'headsRoot', 'sealsRoot', 'requestRoot', 'receiptsRoot'] as const

/** A header's canonical bytes: `[logId, domainId, params, topics, prefixBindings, heads, seals, request, receipts]`. */
export function encodeDomainHeader(header: DomainHeader): Uint8Array {
  if (!(header.logId instanceof Uint8Array) || header.logId.length !== 32) throw new RangeError('DOMAIN_HEADER_INVALID:logId')
  if (typeof header.domainId !== 'string' || header.domainId.length === 0 ||
      new TextEncoder().encode(header.domainId).length > MAX_DOMAIN_ID_BYTES) throw new RangeError('DOMAIN_HEADER_INVALID:domainId')
  const roots = DOMAIN_HEADER_ROOTS.map(field => {
    const root = header[field]
    if (root !== null && (!(root instanceof Uint8Array) || root.length !== 32)) throw new RangeError(`DOMAIN_HEADER_INVALID:${field}`)
    return root
  })
  return encodeCanonicalCbor([header.logId, header.domainId, ...roots])
}

/** `hashDomain('domainHeader', encodeDomainHeader(header))`: what a checkpoint commits a domain's state as. */
export function computeDomainStateRoot(header: DomainHeader): Uint8Array {
  return hashDomainSync('domainHeader', encodeDomainHeader(header))
}

const HEX64 = /^[0-9a-f]{64}$/u
const HEX_KEY = /^[0-9a-f]{3904}$/u

/**
 * The key an author's head is kept under: its 32-byte principal id (`principalIdHexSync`), as
 * lowercase hex. A program may ask by ML-DSA-65 public key (hex) or by principal id; anything else
 * names no author.
 */
export function authorHeadKey(author: string): string | null {
  if (HEX64.test(author)) return author
  if (HEX_KEY.test(author)) return principalIdHexSync(hexToBytes(author))
  return null
}

export interface PathSealRule {
  readonly topic: string
  readonly path: readonly string[]
  readonly mode: 'frozen' | 'append-only'
}

export interface CommandOutcomeRecord {
  readonly factId: string
  readonly partIndex: number
  readonly topic: string
  readonly status: 'accepted' | 'rejected' | 'fuel_exhausted' | 'yielded'
  readonly reason?: string
  readonly continuation?: DurableContinuation
  readonly usage: UsageVector
  readonly totalFuel: number
}

/** A value, or a promise of one: sandboxed programs (QuickJS, WASM, SQLite-CAS) answer asynchronously. */
export type MaybePromise<T> = T | Promise<T>

/** A fact of a parallel window run ahead of its turn, from the state at the start of the window. */
interface TopicTrial {
  /** The topics its parts command. */
  readonly topics: readonly string[]
  /**
   * What it read: topics (a topic of a program with `slots` names only the rest of its state) and,
   * for a whole read of such a topic, its slots (`slotKey`). Also the topics its derived applies ran on.
   */
  readonly reads: Set<string>
  /**
   * What its commit writes: its parts' and their derived applies' topics, or for a part of a
   * program with `slots` that kept the rest of its state, only that topic's slots (`commit` sets it).
   */
  writes: readonly string[]
  /** Whether it read the fold heads (any earlier commit then makes it stale). */
  heads: boolean
  /**
   * The largest `fuel of its earlier parts + part budget` among the statement gas checks it
   * passed: committed at statement fuel `F`, it folds as serially iff `F + need` stays in budget.
   */
  need: number
  commit?: () => void
}

/** How many trials, and facts, one parallel window holds (memory bounds: no result depends on them). */
const WINDOW_TRIALS = 32
const WINDOW_FACTS = 128

export interface DomainProgram {
  /** Commands the on-log binding permits to create a direct child using
   * this same pinned reducer. The command still needs normal write standing. */
  readonly instanceCommands?: readonly string[]
  /** A pure, reentrant reducer whose result can be discarded and retried.
   * Bindings with effectful hosts or derivation evidence must leave this off. */
  readonly parallel?: boolean
  /**
   * A `parallel` reducer whose expensive work is a derivation memoized by its inputs and read set
   * (a page-log program with a derive host): running it again costs a reducer call, so the fold
   * tries it ahead of its turn even behind an earlier write to its topic (docs/PARALLEL_FOLDS.md).
   */
  readonly memoized?: boolean
  /**
   * Fields of its state, each a list of per-operation records it keeps the newest `n` of (`{ results: 32 }`):
   * the fold hands `reduce` the state without them and adds what it returns in `append` (the
   * reducer never reads them, so parts that only append, and keep the rest, commute). Each
   * appended record is the fold's at the part's turn; queries see the whole state.
   */
  readonly slots?: Readonly<Record<string, number>>
  readonly hash: string
  reduce(
    state: unknown,
    command: string,
    input: unknown,
    ctx: DomainFoldContext,
  ): MaybePromise<{
    readonly state: unknown
    readonly continuation?: DurableContinuation
    /**
     * Topics of this domain to run `applyFrom { topic: <this part's topic> }` on right after this
     * part, as the same author in the same fact (derived applies): the writes it staged for them.
     * The part's outcome covers them, and a refused apply refuses the part.
     */
    readonly applies?: readonly string[]
    /** The state is as it was (`state` is ignored): a part of a program with `slots` then writes only its slots. */
    readonly keep?: boolean
    /** Records to add to the program's `slots` fields, in order. */
    readonly append?: Readonly<Record<string, readonly unknown[]>>
  }>
  migrate?(
    prevState: unknown,
    migrationInput: unknown,
    ctx: DomainFoldContext,
  ): MaybePromise<unknown>
  verify?(before: unknown, after: unknown, ctx: DomainFoldContext): MaybePromise<boolean>
}

/** An author's last accepted write in a domain fold: its fact id and effective time. Kept by principal id (`authorHeadKey`). */
export interface DomainAuthorHead {
  readonly opId: string
  readonly authorTimestampMs: number
}

/**
 * What a domain fold knows of its own history, as programs read it (`ctx.topicLastOpId`,
 * `ctx.authorLastOpId`, `ctx.authorLastOpTime`, SQL `chronolog_topic_last_op`,
 * `chronolog_author_last_op`). Ids are fact ids, as `UnsignedFact.assumes` names them and
 * programs see their own write's as `tx.factId`. `known` says whether a topic or author missing
 * from a map never wrote (`true`, a domain fold) or is unknown (`false`, a fold that keeps no
 * history), which a program must not take for "never wrote".
 */
export interface DomainFoldHeads {
  readonly topics: ReadonlyMap<string, string>
  /** By principal id (lowercase hex); look up with `authorHeadKey`. */
  readonly authors: ReadonlyMap<string, DomainAuthorHead>
  readonly known: boolean
}

/** Heads of a fold that keeps none (an ephemeral topic): every lookup is unknown, never "never wrote". */
export const UNKNOWN_FOLD_HEADS: DomainFoldHeads = Object.freeze({
  topics: new Map<string, string>(),
  authors: new Map<string, DomainAuthorHead>(),
  known: false,
})

export interface DomainFoldContext {
  readonly author: Uint8Array
  readonly authorHex: string
  /** `principalIdHexSync(author)`: the key of the author's head. */
  readonly authorPrincipalIdHex: string
  readonly factId: string
  /** Semantic invocation identity independent of hedged signatures and optional evidence parts. */
  readonly intentId: string
  /**
   * The request this command belongs to: the fact's signed `commandId`, else its `intentId`.
   * Retries of one request share it (programs' `tx.operationId` and effect identity).
   */
  readonly commandId: string
  /**
   * The fact's command parts in order (`tx.updates`), and which of them this one is
   * (`tx.updateIndex`): two updates of one topic in one write are two updates.
   */
  readonly updates: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  readonly updateIndex: number
  /** Content the fact declares beyond its parts (`UnsignedFact.content`; a private fact's only declarations). */
  readonly content: readonly string[]
  readonly effectiveTimeMs: number
  /** The domain the command folds in, and its label. */
  readonly domain: string
  readonly label: FactLabel
  /** The topic the command targets. */
  readonly topic: string
  /** Settled (true) or provisional (false) evaluation. */
  readonly settled: boolean
  readonly meter: SovereignFuelMeter
  /** Every topic this command may read under the flow rule, by name (states are copies). */
  readableTopics(): Readonly<Record<string, unknown>>
  /** Each principal's capabilities at the command's authority position (absent: no authority). */
  authorityGrants(): Readonly<Record<string, readonly string[]>> | undefined
  /** The program hash each topic of this domain runs, for nested reads of other topics. */
  topicPrograms(): ReadonlyMap<string, string>
  /** The domain's topic and author heads before this write (the whole fact: its parts commit together). */
  foldHeads(): DomainFoldHeads
  can(action: string, resource: string, principalHex?: string): boolean
  /** Present when the author wrote as a guest: a key that has not joined the log. */
  readonly guest?: GuestStanding
  /**
   * The account the author signed in as (`tx.account`): a member device's account, or a signed-in
   * guest's. Absent for a device that joined without one and for anyone's write.
   */
  readonly account?: string
  readTopic(topic: string): unknown
  importLocalView(domain: string, viewName: string, key: string): unknown
}

/** One settlement statement's facts (or the local provisional queue), as `applyBatch` takes them. */
export interface ApplyBatchParams {
  readonly facts: readonly SignedFact[]
  readonly authorityPosition: number
  readonly authority: AuthorityOracle
  readonly statementTimeMs: number
  readonly isSettled: boolean
  readonly height?: number
  readonly topicDomainLookup?: (topic: string) => string
  /**
   * Fuel the statement already used in an earlier call: a fold that goes on with the rest of a
   * batch after an interruption (`FoldInterruptedError.folded`) passes what the first part used,
   * so the statement's budget (`perStatementMaxFuel`) is the same as in one call.
   */
  readonly statementFuelUsed?: number
}

export interface ApplyBatchResult {
  readonly outcomes: readonly CommandOutcomeRecord[]
  readonly statementFuelUsed: number
}

export interface AuthorityOracle {
  /** An exact binding or genesis reservation in any domain outranks a template. */
  reservedTopic?(name: string, position: number): boolean
  can(principalHex: string, action: string, resource: string, position: number): boolean
  isSealed(capability: string, resource: string, position: number): boolean
  fuelBudget(
    principalHex: string,
    topic: string,
    position: number,
  ): { readonly mode: 'metered'; readonly max: number } | { readonly mode: 'unmetered' }
  /** Each principal's capabilities at `position`, as data for sandboxed programs (`ctx.can`). */
  grants?(position: number): Readonly<Record<string, readonly string[]>>
  /**
   * The standing of `fact`'s author, a key that has not joined, writing a command to `topic` at
   * `position`: its sign-in account when its fact carries a valid credential (`null` without one),
   * and `joins` where the page is open to it (its write joins the page: a member's write). Without
   * `joins` it is a guest: a grant to `@anyone`, `@signed-in` or its key gives `write` on the topic.
   * `undefined`: neither, and always for a joined device.
   */
  guest?(fact: SignedFact, topic: string, position: number, timeMs: number): GuestStanding | undefined
  /** The account member device `principalHex` signed in as at `position` (absent: none). */
  account?(principalHex: string, position: number): string | undefined
  /** Whether a moderator withdrew fact `factId` (`withdraw`) as of `position`: replicas fold it as if never sent. */
  withdrawn?(factId: string, position: number): boolean
}

/** A guest writer's standing: the account its credential names, or `null` (anyone's write). */
export interface GuestStanding {
  readonly account: string | null
  /** The name a signed-in guest writes under (`guest_name`); absent when it stays anonymous. */
  readonly displayName?: string
  /**
   * Present where the page is open to this key (a grant to `@anyone` or `@signed-in` on the page
   * gives it `write` there): its write joins the page, so it writes as a member under its role,
   * never as a guest, and programs see the words that role gives it (`ctx.can`).
   */
  readonly joins?: { readonly words: readonly string[] }
}

export type ForkScope = 'log' | { readonly domain: string } | { readonly topic: string }
export type ForkLifetime = 'in-memory' | 'local' | 'ephemeral' | 'persistent'
export type ForkBaseCut = 'local' | 'current'

export interface ForkDescriptor {
  readonly scope: ForkScope
  readonly lifetime: ForkLifetime
  readonly baseCut: ForkBaseCut
  readonly parentLogId: string
  readonly parentHeight: number
  readonly provisional: boolean
  readonly following: 'none' | 'all' | { readonly domain: string }
  readonly stateRoot: string
}

export class FlowRuleViolationError extends Error {
  readonly code = 'flow_rule_violation' as const
  constructor(message: string) {
    super(`flow_rule_violation: ${message}`)
    this.name = 'FlowRuleViolationError'
  }
}

/**
 * A command's deterministic refusal: every replica folding the same fact from the same state
 * refuses it alike, so the fold commits it as a `rejected` outcome whose `reason` is this message.
 * A program refuses a command only by throwing this (or by running out of fuel,
 * `SovereignFuelExhaustedError`); the fold's own checks (seals, postconditions, upgrades) throw it
 * too. Any other error a program throws is a host fault: it interrupts the fold
 * (`FoldInterruptedError`) and never becomes an outcome.
 */
export class ProgramRejectedError extends Error {
  constructor(readonly code: string, readonly detail?: string) {
    super(detail === undefined ? code : `${code}: ${detail}`)
    this.name = 'ProgramRejectedError'
  }
}

/**
 * Why a fold stopped before a fact without deciding it:
 * - `missing-content`: a content node the fact's program reads is not on this device (`missing`
 *   names it); the fold goes on once the node is fetched.
 * - `host-fault`: anything else that depends on this device rather than on the log (a sandbox or
 *   runtime crash, a failed fetch, a local inconsistency, an unexpected exception); the fold is
 *   tried again on the next sync or open.
 * - `derivation-pending`: the fact's program asked for a derivation (`derivation` names it) that
 *   nobody has claimed yet and that this replica leaves unexecuted until a claim arrives or its
 *   user needs it; the fold goes on from this fact when either happens.
 * - `key-missing`: the fact's program reads or seals private content under a group epoch key this
 *   device does not hold yet (`key` names it), typically an older epoch's key another member still
 *   has to share; the fold goes on from this fact once the key arrives (tried again on every sync).
 */
export type FoldInterruptionReason = 'missing-content' | 'host-fault' | 'derivation-pending' | 'key-missing'

/** A private group's epoch key (`key-missing`). */
export interface FoldInterruptionKey {
  readonly group: string
  readonly epoch: number
}

/** What stopped a domain's fold before a fact (as `LogSession.interruptedFolds` reports it). */
export interface FoldInterruption {
  readonly reason: FoldInterruptionReason
  /** Content hashes (lowercase hex) to fetch before a retry can get further; empty for a host fault. */
  readonly missing: readonly string[]
  /** The fact the fold stopped before: it has no outcome and changed no state. Absent until the fold names it. */
  readonly factId?: string
  /** The derivation hash the fold waits for (`derivation-pending`). */
  readonly derivation?: string
  /** The epoch key the fold waits for (`key-missing`), when the reader could name it. */
  readonly key?: FoldInterruptionKey
  /** What went wrong, for people: never part of any state or outcome. */
  readonly message: string
}


/** The part of a batch `applyBatch` folded before an interruption. */
export interface FoldedPrefix {
  /** How many of the batch's facts were folded (their outcomes and state are committed). */
  readonly facts: number
  readonly outcomes: readonly CommandOutcomeRecord[]
  /** Fuel those facts used toward the statement's budget (`ApplyBatchParams.statementFuelUsed`). */
  readonly statementFuelUsed: number
}

/**
 * The fold stopped before a fact on a fault of this device, not of the log: nothing of that fact
 * (and nothing after it in the batch) is committed, so the fact stays pending and is folded when
 * a retry gets past the fault (after fetching `missing`, on the next sync, or on the next open).
 * Every replica that does get past it decides it alike; no replica decides it differently because
 * it lacked something.
 *
 * A program raises it for a fault it detects itself, e.g. a content node it needs and cannot read:
 * `throw new FoldInterruptedError({ reason: 'missing-content', missing: [hash] })`. The fold also
 * raises it for every error that is not a deterministic outcome (`ProgramRejectedError`, fuel
 * exhaustion): `applyBatch` rejects with it, `factId` and `folded` set.
 */
export class FoldInterruptedError extends Error implements FoldInterruption {
  readonly code = 'FOLD_INTERRUPTED' as const
  readonly reason: FoldInterruptionReason
  readonly missing: readonly string[]
  /**
   * Content trees the missing nodes belong to, when the reader knows it reads them whole (a WASI
   * run's package, drive file or program): fetching each tree at once spares a restart per node.
   */
  readonly trees: readonly string[]
  /**
   * Nodes the reader reads alone, without what they link (a WASI run's mounted package roots):
   * the missing node and those it will likely read next, fetched together in one request.
   */
  readonly nodes: readonly string[]
  readonly factId?: string
  readonly derivation?: string
  readonly key?: FoldInterruptionKey
  /** The fault, as the error that raised it described it. */
  readonly detail?: string
  /**
   * Set by `applyBatch`: what of the batch it folded before this fact. A retry goes on with
   * `facts.slice(folded.facts)` and `statementFuelUsed: folded.statementFuelUsed`.
   */
  readonly folded?: FoldedPrefix

  constructor(init: {
    readonly reason: FoldInterruptionReason
    readonly missing?: readonly string[]
    readonly trees?: readonly string[]
    readonly nodes?: readonly string[]
    readonly factId?: string
    readonly derivation?: string
    readonly key?: FoldInterruptionKey
    readonly folded?: FoldedPrefix
    /** A description of the fault (defaults to one from `reason` and `missing`). */
    readonly detail?: string
    readonly cause?: unknown
  }) {
    const missing = [...new Set(init.missing ?? [])].sort()
    const trees = [...new Set(init.trees ?? [])].sort()
    const nodes = [...new Set(init.nodes ?? [])].sort()
    for (const h of [...missing, ...trees, ...nodes]) if (!HEX64.test(h)) throw new Error(`FOLD_INTERRUPTION_INVALID_HASH:${h}`)
    if (init.derivation !== undefined && !HEX64.test(init.derivation)) throw new Error(`FOLD_INTERRUPTION_INVALID_HASH:${init.derivation}`)
    if ((init.reason === 'derivation-pending') !== (init.derivation !== undefined)) throw new Error('FOLD_INTERRUPTION_DERIVATION_MISMATCH')
    if (init.key !== undefined && (init.reason !== 'key-missing' || typeof init.key.group !== 'string' || !Number.isSafeInteger(init.key.epoch))) throw new Error('FOLD_INTERRUPTION_KEY_MISMATCH')
    const what = init.reason === 'missing-content'
      ? `waiting for content ${missing.length > 0 ? missing.join(', ') : '(unnamed)'}`
      : init.reason === 'derivation-pending' ? `waiting for a claim of derivation ${init.derivation}`
      // The detail's code (CONTENT_KEY_MISSING) stays in the text, for pages that explain codes
      : init.reason === 'key-missing' ? `waiting for the key of ${init.key !== undefined ? `group ${init.key.group} epoch ${init.key.epoch}` : 'older private content'}${init.detail !== undefined ? ` (${init.detail})` : ''}`
      : `host fault${init.detail !== undefined ? `: ${init.detail}` : ''}`
    super(`FOLD_INTERRUPTED: ${what}${init.factId !== undefined ? ` (before fact ${init.factId})` : ''}`, init.cause === undefined ? undefined : { cause: init.cause })
    this.name = 'FoldInterruptedError'
    this.reason = init.reason
    this.missing = missing
    this.trees = trees
    this.nodes = nodes
    if (init.factId !== undefined) this.factId = init.factId
    if (init.derivation !== undefined) this.derivation = init.derivation
    if (init.key !== undefined) this.key = { group: init.key.group, epoch: init.key.epoch }
    if (init.detail !== undefined) this.detail = init.detail
    if (init.folded !== undefined) this.folded = init.folded
  }
}

/**
 * Whether an error a fold caught is a deterministic outcome of the fact (a refusal, fuel
 * exhaustion, a flow-rule violation) rather than a fault of this device.
 */
function isDeterministicOutcome(err: unknown): boolean {
  return err instanceof ProgramRejectedError || err instanceof SovereignFuelExhaustedError || err instanceof FlowRuleViolationError
}

/**
 * The interruption an error that is not a deterministic outcome stands for. A missing content
 * node is recognized by its code (`MISSING_DEPENDENCY` from the reducer sandbox, `CAS_MISSING_NODE`
 * from a content store, `PROLLY_NODE_MISSING` from a prolly tree) and hash, since the kernel
 * depends on none of those packages.
 */
function interruptionOf(err: unknown, factId: string, folded: FoldInterruptedError['folded']): FoldInterruptedError {
  const at = { factId, ...(folded !== undefined ? { folded } : {}), cause: err }
  if (err instanceof FoldInterruptedError) {
    return new FoldInterruptedError({ reason: err.reason, missing: err.missing, trees: err.trees, nodes: err.nodes, ...(err.derivation !== undefined ? { derivation: err.derivation } : {}), ...(err.key !== undefined ? { key: err.key } : {}), ...(err.detail !== undefined ? { detail: err.detail } : {}), ...at })
  }
  const rec = err !== null && typeof err === 'object' ? err as { readonly code?: unknown; readonly hash?: unknown; readonly treeRoot?: unknown; readonly nodes?: unknown } : {}
  if ((rec.code === 'MISSING_DEPENDENCY' || rec.code === 'CAS_MISSING_NODE' || rec.code === 'PROLLY_NODE_MISSING') && typeof rec.hash === 'string' && HEX64.test(rec.hash)) {
    // A node of a tree read whole (`MissingContentTreeError`) names its tree, fetched at once;
    // one read alone (`MissingContentNodesError`) names the nodes fetched alone with it.
    const trees = typeof rec.treeRoot === 'string' && HEX64.test(rec.treeRoot) ? [rec.treeRoot] : []
    const nodes = Array.isArray(rec.nodes) && rec.nodes.every(h => typeof h === 'string' && HEX64.test(h)) ? rec.nodes as string[] : []
    return new FoldInterruptedError({ reason: 'missing-content', missing: [rec.hash], trees, nodes, ...at })
  }
  return new FoldInterruptedError({ reason: 'host-fault', detail: err instanceof Error ? err.message : String(err), ...at })
}

function getAtPath(obj: unknown, path: readonly string[]): unknown {
  let cur: unknown = obj
  for (const key of path) {
    if (cur === null || typeof cur !== 'object') return undefined
    cur = (cur as Record<string, unknown>)[key]
  }
  return cur
}

function cloneTopicState(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value
  const proto = Object.getPrototypeOf(value) as unknown
  if (proto === Object.prototype) {
    const rec = value as Record<string, unknown>
    const copy: Record<string, unknown> = {}
    for (const key of Object.keys(rec)) {
      const v = rec[key]
      if (v !== null && typeof v === 'object') {
        return structuredClone(value)
      }
      copy[key] = v
    }
    return copy
  }
  return structuredClone(value)
}

function canonicalEqual(a: unknown, b: unknown): boolean {
  return bytesToHex(sha256Sync(encodeKernelCbor(a))) === bytesToHex(sha256Sync(encodeKernelCbor(b)))
}

/** Check domain-local path-seal invariants (`frozen` and `append-only`, §12.5). */
export function checkPathSeals(
  topic: string,
  before: unknown,
  after: unknown,
  seals: readonly PathSealRule[],
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  for (const seal of seals) {
    if (seal.topic !== topic) continue
    const prevVal = getAtPath(before, seal.path)
    const nextVal = getAtPath(after, seal.path)
    if (seal.mode === 'frozen') {
      if (prevVal !== undefined && !canonicalEqual(prevVal, nextVal)) {
        return { ok: false, reason: `PATH_SEAL_FROZEN:${topic}.${seal.path.join('.')}` }
      }
    } else if (seal.mode === 'append-only') {
      if (Array.isArray(prevVal)) {
        if (!Array.isArray(nextVal) || nextVal.length < prevVal.length) {
          return { ok: false, reason: `PATH_SEAL_APPEND_ONLY:${topic}.${seal.path.join('.')}` }
        }
        for (let i = 0; i < prevVal.length; i++) {
          if (!canonicalEqual(prevVal[i], nextVal[i])) {
            return { ok: false, reason: `PATH_SEAL_APPEND_ONLY:${topic}.${seal.path.join('.')}[${i}]` }
          }
        }
      } else if (prevVal !== null && typeof prevVal === 'object') {
        if (nextVal === null || typeof nextVal !== 'object' || Array.isArray(nextVal)) {
          return { ok: false, reason: `PATH_SEAL_APPEND_ONLY:${topic}.${seal.path.join('.')}` }
        }
        for (const [k, v] of Object.entries(prevVal as Record<string, unknown>)) {
          if (!canonicalEqual(v, (nextVal as Record<string, unknown>)[k])) {
            return { ok: false, reason: `PATH_SEAL_APPEND_ONLY:${topic}.${seal.path.join('.')}.${k}` }
          }
        }
      } else if (typeof prevVal === 'string') {
        // A string only grows at its end
        if (typeof nextVal !== 'string' || !nextVal.startsWith(prevVal)) {
          return { ok: false, reason: `PATH_SEAL_APPEND_ONLY:${topic}.${seal.path.join('.')}` }
        }
      } else if (prevVal !== undefined && prevVal !== null && !canonicalEqual(prevVal, nextVal)) {
        // Any other value, once set, stays
        return { ok: false, reason: `PATH_SEAL_APPEND_ONLY:${topic}.${seal.path.join('.')}` }
      }
    }
  }
  return { ok: true }
}

/**
 * The Flow Rule (§3.3):
 *  - A participant evaluates every label it holds keys for.
 *  - A zero-key service holds `{ 'public' }` and evaluates public folds identically (no `blindHostMode`!).
 *  - A fold in partition L reads only partitions whose label <= L (`public` and L itself).
 */
export function flowRulePermitsRead(readerLabel: FactLabel, targetLabel: FactLabel): boolean {
  if (targetLabel === 'public') return true
  return readerLabel === targetLabel
}

/** The key a trial's reads and writes name a topic's `slots` by (topic names hold no NUL). */
const slotKey = (topic: string): string => `${topic}\0slots`
const isSlotKey = (key: string): boolean => key.endsWith('\0slots')

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

/** A topic's state without its program's `slots` fields: what `reduce` receives. */
function withoutSlots(state: unknown, slots: Readonly<Record<string, number>>): unknown {
  if (!isRecord(state) || !Object.keys(slots).some(f => Object.hasOwn(state, f))) return state
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(state)) if (!Object.hasOwn(slots, k)) out[k] = v
  return out
}

/**
 * A slots topic's next state: `base` (the rest, without slots) with each slot of `prev` extended by
 * `append` and cut to its newest `n`. A slot `prev` lacks and nothing appends to stays absent.
 */
function withSlots(base: unknown, prev: unknown, append: ReadonlyMap<string, readonly unknown[]>,
  slots: Readonly<Record<string, number>>, topic: string): unknown {
  const fields = Object.keys(slots).filter(f => (isRecord(prev) && Object.hasOwn(prev, f)) || (append.get(f)?.length ?? 0) > 0)
  if (fields.length === 0) return base
  if (!isRecord(base)) throw new ProgramRejectedError('SLOTS_NEED_OBJECT_STATE', topic)
  const out: Record<string, unknown> = { ...base }
  for (const f of fields) {
    const before = isRecord(prev) && Array.isArray(prev[f]) ? prev[f] as unknown[] : []
    out[f] = [...before, ...(append.get(f) ?? [])].slice(-slots[f]!)
  }
  return out
}

/** What one fact wrote to a slots topic: the rest of its state (or `keep`), its slot records, or all of it (`full`). */
interface SlotsDelta {
  full: boolean
  base: { readonly value: unknown } | 'keep'
  readonly append: Map<string, unknown[]>
}

/** How many records one part may append (`append`), over all slots. */
const MAX_APPEND = 64

/** A part's `append` as the fold takes it: records for declared slots, at most `MAX_APPEND` in all. */
function appendOf(append: unknown, slots: Readonly<Record<string, number>>, topic: string): Map<string, unknown[]> {
  const out = new Map<string, unknown[]>()
  if (append === undefined) return out
  if (!isRecord(append)) throw new ProgramRejectedError('APPEND_INVALID', topic)
  let count = 0
  for (const [f, recs] of Object.entries(append)) {
    if (!Object.hasOwn(slots, f) || !Array.isArray(recs)) throw new ProgramRejectedError('APPEND_INVALID', topic)
    count += recs.length
    if (recs.length > 0) out.set(f, [...(recs as readonly unknown[])])
  }
  if (count > MAX_APPEND) throw new ProgramRejectedError('APPEND_INVALID', topic)
  return out
}

/** How many topics one part may apply to (`applies`). */
const MAX_APPLIES = 64

/** A part's derived applies as the fold takes them: distinct topics other than its own, else it is refused. */
function appliesOf(applies: unknown, source: string): readonly string[] {
  if (applies === undefined) return []
  if (!Array.isArray(applies) || applies.length > MAX_APPLIES || applies.some(t => typeof t !== 'string' || t.length === 0 || t === source) ||
    new Set(applies).size !== applies.length) throw new ProgramRejectedError('APPLY_INVALID', source)
  return applies as readonly string[]
}

/**
 * Core Domain Fold Engine (§3.3, §3.4, §6.1–§6.5).
 *
 * Implements:
 *  - strict flow rule & domain isolation (`cross_domain_write`),
 *  - intra-batch deterministic ordering,
 *  - atomic `upgrade(topic, newProgramHash, migrationInput)` + `verify(before, after)`,
 *  - path-seal invariants,
 *  - 3-layer sovereign fuel/gas (`SovereignFuelMeter` + `CostSchedule` + `perStatementMaxFuel`),
 *  - built-in `outcome(FactId, PartIdx, Status, Usage)` lookup map,
 *  - unified fork (`local` provisional cut vs. `settled` cut) for offline `simulate` / `forkSql` and durable forks.
 */
/** A domain's settled state as data (`DomainFoldEngine.exportState`): what a checkpoint carries. */
export interface DomainFoldState {
  /** `[topic, programHash or null, state]`, by topic. */
  readonly topics: readonly (readonly [string, string | null, unknown])[]
  readonly prefixBindings: readonly (readonly [string, string])[]
  readonly settledHeight: number
  /** `[topic, factId]`: each written topic's last accepted write (what `UnsignedFact.assumes` names), by topic. */
  readonly lastOps: readonly (readonly [string, string])[]
  /** `[principalId, factId, effectiveTimeMs]`: each author's last accepted write, by principal id. */
  readonly authorLastOps: readonly (readonly [string, string, number])[]
  /**
   * The ids of the family facts this log folded as imports (ascending; absent when none): each one
   * folds once, however many imports carry it and whichever replica, checkpoint or reopen folds them.
   */
  readonly imported?: readonly string[]
}

export class DomainFoldEngine {
  readonly domain: string
  readonly label: FactLabel
  readonly isDefaultDomain: boolean
  readonly topics: ReadonlySet<string>
  /**
   * The log this fold belongs to: a family command enters it as itself only when it is the
   * command's home (the copy its target names, else the root), and an import never carries one of
   * its own commands, so no command reaches the fold both ways.
   */
  readonly logId: string
  /** The log's fork family root (`familyRootOf` its genesis), when known: family facts of another family are refused. */
  readonly familyRootLogId: string | undefined
  readonly #programs = new Map<string, DomainProgram>()
  readonly #bindings = new Map<string, string>() // topic -> programHash
  /**
   * When each topic was first bound on-log (author time; `setBoundSince`): a command dated before it
   * finds the topic unbound (`TOPIC_UNBOUND_AT_TIME`), whatever binding this engine holds now and
   * whether or not the fold has reached the binding. Configuration from the log's authority, like
   * the bindings: not part of the state.
   */
  readonly #boundSince = new Map<string, number>()
  readonly #prefixBindings = new Map<string, string>() // topicPrefix -> default programHash for dynamic topics
  #state = new TopicState()
  #commitment = new FoldCommitment()
  readonly #outcomes = new Map<string, CommandOutcomeRecord>() // `${factId}:${partIdx}` -> outcome
  readonly #lastOps = new Map<string, string>() // topic -> fact id of its last accepted write
  readonly #authorLastOps = new Map<string, DomainAuthorHead>() // principal id hex -> its last accepted write
  readonly #imported = new Set<string>() // ids of the family facts folded as imports (`DomainFoldState.imported`)
  readonly #heads: DomainFoldHeads = { topics: this.#lastOps, authors: this.#authorLastOps, known: true }
  readonly #pathSeals: PathSealRule[] = []
  #costSchedule: CostSchedule
  #verificationMaxFuel: number | undefined
  #settledHeight = -1

  constructor(options: {
    readonly domain: string
    readonly label: FactLabel
    readonly isDefaultDomain: boolean
    readonly topics: readonly string[]
    readonly logId: string
    readonly familyRootLogId?: string
    readonly costSchedule?: CostSchedule
    readonly verificationMaxFuel?: number
  }) {
    this.domain = options.domain
    this.label = options.label
    this.isDefaultDomain = options.isDefaultDomain
    this.topics = new Set(options.topics)
    this.logId = options.logId
    this.familyRootLogId = options.familyRootLogId
    this.#costSchedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
    this.#verificationMaxFuel = options.verificationMaxFuel
  }

  registerProgram(program: DomainProgram): void {
    this.#programs.set(program.hash, program)
  }

  bindInitial(topic: string, programHash: string, initialState: unknown = {}): void {
    if (!this.topics.has(topic)) (this.topics as Set<string>).add(topic)
    this.#commitment.topic(topic)
    this.#bindings.set(topic, programHash)
    this.#state.set(topic, initialState instanceof TopicPage ? initialState : structuredClone(initialState))
  }

  /**
   * Authorize dynamic topic instantiation under `prefix` (e.g. `proc/` for spawned processes).
   * When a command targets an unbound topic matching the longest registered prefix, the kernel
   * verifies `authority.can(author, 'bind', topic)` and atomically binds + initializes the topic
   * inside the same staged transaction (rolling back cleanly if any part of the fact fails).
   */
  bindPrefix(prefix: string, programHash: string): void {
    if (!prefix) throw new Error('Prefix binding must be non-empty')
    this.#prefixBindings.set(prefix, programHash)
  }

  listPrefixBindings(): ReadonlyMap<string, string> {
    return this.#prefixBindings
  }

  resolvePrefixBinding(topic: string): string | undefined {
    let bestPrefix = ''
    let bestProgram: string | undefined
    for (const [prefix, programHash] of this.#prefixBindings) {
      if (topic.startsWith(prefix) && prefix.length > bestPrefix.length) {
        bestPrefix = prefix
        bestProgram = programHash
      }
    }
    return bestProgram
  }

  /** A root template owns exactly one level. A child cannot become a
   * template itself, and an exact binding always takes precedence. */
  instanceTemplate(topic: string): string | undefined {
    const slash = topic.indexOf('/')
    if (slash < 1 || this.topics.has(topic) || !/^[A-Za-z0-9._-]{1,64}$/u.test(topic.slice(slash + 1)) ||
      ['.', '..'].includes(topic.slice(slash + 1))) return undefined
    const name = topic.slice(0, slash)
    const hash = this.#bindings.get(name)
    return hash && this.#programs.get(hash)?.instanceCommands?.length ? name : undefined
  }

  addPathSeal(seal: PathSealRule): void {
    this.#pathSeals.push(seal)
  }

  setCostSchedule(schedule: CostSchedule): void {
    this.#costSchedule = schedule
  }

  /**
   * Bind `topic` to another program outside a command (an on-log `bind` register changed). The
   * topic keeps its state when it has one, and starts from `initialState` when it has none.
   */
  rebind(topic: string, programHash: string, initialState: unknown = {}): void {
    if (!this.topics.has(topic)) (this.topics as Set<string>).add(topic)
    this.#commitment.topic(topic)
    this.#bindings.set(topic, programHash)
    if (!this.#state.has(topic)) this.#state.set(topic, structuredClone(initialState))
  }

  /** Install a verified on-log migration atomically, subject to the same seals as an upgrade part. */
  bindMigrated(topic: string, programHash: string, state: unknown): void {
    if (!this.hasProgram(programHash)) throw new ProgramRejectedError('UPGRADE_PROGRAM_MISSING')
    const seal = checkPathSeals(topic, this.#state.get(topic), state, this.#pathSeals)
    if (!seal.ok) throw new ProgramRejectedError(seal.reason)
    this.bindInitial(topic, programHash, state)
  }

  hasProgram(programHash: string): boolean {
    return this.#programs.has(programHash)
  }

  /** Every topic's state, by name (shared values: callers must not change them). */
  topicStates(copyValues = false): ReadonlyMap<string, unknown> {
    return this.#state.snapshot(copyValues)
  }

  getBinding(topic: string): string | undefined {
    return this.#bindings.get(topic)
  }

  /**
   * Tell the engine that the log first binds `topic` at author time `ms` (an on-log `bind`, known
   * before the fold reaches it): a command on it dated earlier is refused (`TOPIC_UNBOUND_AT_TIME`).
   */
  setBoundSince(topic: string, ms: number): void {
    this.#boundSince.set(topic, ms)
  }

  /** When `topic` was first bound on-log, as `setBoundSince` was told (undefined: from the genesis, or not told). */
  boundSince(topic: string): number | undefined {
    return this.#boundSince.get(topic)
  }

  /** The program hash each bound topic runs (shared map: callers must not change it), as a write's `ctx.topicPrograms()` sees it. */
  topicPrograms(): ReadonlyMap<string, string> {
    return this.#bindings
  }

  /** A change token for subscribers. Comparing it never reads the page. */
  topicIdentity(topic: string): unknown { return this.#state.raw(topic) }

  async hydrateTopics(names: Iterable<string> = this.topics): Promise<void> {
    const pending = new Set<TopicPage>()
    for (const name of names) {
      const value = this.#state.raw(name)
      if (value instanceof TopicPage && !value.resident) pending.add(value)
    }
    await Promise.all([...pending].map(page => page.hydrate()))
  }

  getTopicState(topic: string): unknown {
    return this.#state.get(topic)
  }

  /** The fact id of `topic`'s last accepted write; `null` while no write changed it. */
  getTopicLastOp(topic: string): string | null {
    return this.#lastOps.get(topic) ?? null
  }

  /** Cryptographic commitment digest of `topic`'s binding, state, and last op (`null` if unknown). */
  getTopicStateRoot(topic: string): string | null {
    if (!this.topics.has(topic)) return null
    this.computeStateRoot()
    return this.#commitment.topicHash(topic)
  }

  /**
   * The topic and author heads, live (shared maps: callers must not change them, and copy them to
   * keep a point in time). Facts change them only when a fact commits.
   */
  foldHeads(): DomainFoldHeads {
    return this.#heads
  }

  getOutcome(factId: string, partIndex: number): CommandOutcomeRecord | undefined {
    return this.#outcomes.get(`${factId}:${partIndex}`)
  }

  listOutcomes(): readonly CommandOutcomeRecord[] {
    return [...this.#outcomes.values()]
  }

  /**
   * The domain's settled state as data: each topic's binding and state, and the settled height.
   * A checkpoint carries it (`importState` puts it into a fresh engine); outcomes of
   * the facts before it are history, not state, and stay out.
   */
  exportState(localPages = false): DomainFoldState {
    const topics: Array<readonly [string, string | null, unknown]> = []
    for (const topic of [...this.topics].sort()) topics.push([topic, this.#bindings.get(topic) ?? null, (localPages ? this.#state.raw(topic) : this.#state.get(topic)) ?? null])
    const byKey = ([a]: readonly [string, string], [b]: readonly [string, string]) => (a < b ? -1 : a > b ? 1 : 0)
    return {
      topics,
      prefixBindings: [...this.#prefixBindings].sort(byKey),
      settledHeight: this.#settledHeight,
      lastOps: [...this.#lastOps].sort(byKey),
      authorLastOps: this.#authorHeadEntries(),
      ...(this.#imported.size > 0 ? { imported: [...this.#imported].sort() } : {}),
    }
  }

  /** Whether this fold took family fact `factId` as an import (`DomainFoldState.imported`). */
  hasImported(factId: string): boolean {
    return this.#imported.has(factId)
  }

  #authorHeadEntries(): (readonly [string, string, number])[] {
    return [...this.#authorLastOps.keys()].sort().map(a => {
      const h = this.#authorLastOps.get(a)!
      return [a, h.opId, h.authorTimestampMs] as const
    })
  }

  /**
   * Put back the outcomes recorded with an exported state: a device keeping its own fold across
   * reopen (after `importState`), so the facts before it read as folded here.
   */
  restoreHistory(history: { readonly outcomes: readonly CommandOutcomeRecord[] }): void {
    for (const r of history.outcomes) this.#outcomes.set(`${r.factId}:${r.partIndex}`, r)
  }

  /** Put an exported state into this engine (its programs must be registered by the caller). */
  importState(state: DomainFoldState): void {
    this.#state = new TopicState()
    this.#commitment = new FoldCommitment()
    this.#outcomes.clear()
    this.#lastOps.clear()
    this.#authorLastOps.clear()
    this.#imported.clear()
    for (const id of state.imported ?? []) {
      if (!HEX64.test(id)) throw new Error('FOLD_STATE_INVALID: imported lists fact ids')
      this.#imported.add(id)
    }
    for (const [topic, factId] of state.lastOps) this.#lastOps.set(topic, factId)
    for (const [principal, opId, authorTimestampMs] of state.authorLastOps) {
      if (!HEX64.test(principal)) throw new Error('FOLD_STATE_INVALID: authorLastOps is keyed by principal id')
      this.#authorLastOps.set(principal, { opId, authorTimestampMs })
    }
    for (const [topic, binding, value] of state.topics) {
      if (!this.topics.has(topic)) (this.topics as Set<string>).add(topic)
      if (binding !== null) this.#bindings.set(topic, binding)
      this.#state.set(topic, value instanceof TopicPage ? value : structuredClone(value))
    }
    for (const [prefix, hash] of state.prefixBindings) this.#prefixBindings.set(prefix, hash)
    this.#settledHeight = state.settledHeight
  }

  computeStateRoot(): string {
    return this.#commitment.root(this.topics, topic => [
      this.#bindings.get(topic) ?? '', topicDigest(this.#state.raw(topic) ?? null), this.#lastOps.get(topic) ?? null,
    ], this.#authorLastOps, this.#imported)
  }

  /**
   * Apply a batch of facts belonging to one settlement statement (or local provisional queue).
   * Enforces domain isolation (`cross_domain_write`), flow rule, `perStatementMaxFuel`,
   * atomic `upgrade` + `verify(before, after)`, path seals, and deterministic `outcome` recording.
   *
   * Rejects with `FoldInterruptedError` (and only with it) when folding a fact fails on a fault of
   * this device rather than with an outcome of the fact: the facts before it stay folded
   * (`folded`), nothing of it or after it is, and the settled height does not move.
   */
  async applyBatch(params: ApplyBatchParams): Promise<ApplyBatchResult> {
    // One batch at a time: a batch folds from the state the previous one left (two concurrent
    // writes would otherwise both start from the same state, and the later one would drop the first)
    const run = this.#batches.then(() => this.#applyBatch(params))
    this.#batches = run.then(() => undefined, () => undefined)
    return run
  }

  #batches: Promise<void> = Promise.resolve()

  /** Whether this log is the home of a family target: the copy it names, else its root, in this log's family. */
  #isHome(target: { readonly rootLogId: string; readonly logId?: string }): boolean {
    return (target.logId ?? target.rootLogId) === this.logId && (this.familyRootLogId === undefined || target.rootLogId === this.familyRootLogId)
  }

  /** Why `assumes` fails here (`ASSUMPTION_FAILED:<topic>`), or null when every assumption holds. */
  #failedAssumption(assumes: readonly { readonly topic: string; readonly lastOpId: string | null }[]): string | null {
    for (const a of assumes) {
      if (!this.topics.has(a.topic) || (this.#lastOps.get(a.topic) ?? null) !== a.lastOpId) return `ASSUMPTION_FAILED:${a.topic}`
    }
    return null
  }

  /**
   * The parallel window from `at` (docs/PARALLEL_FOLDS.md): the plain command facts up to a barrier
   * (an upgrade, import or assertion part, an unbound or template topic, a fact without parts).
   * Each is a trial, run at once from the state at the start of the window, when every program it
   * calls is `parallel`, it assumes nothing and no earlier fact of the window claimed one of its
   * topics (a `memoized` program is tried behind such a fact too); else `null`, folded at its turn
   * while later trials go on. A conflicting fact no longer ends the window. Facts after the last
   * trial are left out (they fold as usual).
   */
  #window(facts: readonly SignedFact[], at: number): (TopicTrial | null)[] {
    const window: (TopicTrial | null)[] = []
    const claimed = new Set<string>()
    let trials = 0
    for (let i = at; i < facts.length && window.length < WINDOW_FACTS && trials < WINDOW_TRIALS; i++) {
      const f = facts[i]!
      if (f.parts.length === 0) break
      const topics: string[] = []
      let plain = true, parallel = true, memoized = true
      for (const part of f.parts) {
        if (part.kind !== 'command' || !this.topics.has(part.topic)) { plain = false; break }
        const hash = this.#bindings.get(part.topic)
        const program = hash === undefined ? undefined : this.#programs.get(hash)
        if (program === undefined) { plain = false; break }
        if (program.parallel !== true) parallel = false
        if (program.memoized !== true) memoized = false
        if (!topics.includes(part.topic)) topics.push(part.topic)
      }
      if (!plain) break
      const ahead = parallel && !f.assumes?.length && (memoized || !topics.some(t => claimed.has(t)))
      for (const t of topics) claimed.add(t)
      if (!ahead) {
        window.push(null)
        continue
      }
      window.push({ topics, reads: new Set(), writes: topics, heads: false, need: 0 })
      trials++
    }
    while (window.length > 0 && window[window.length - 1] === null) window.pop()
    return window
  }

  async #applyBatch(params: ApplyBatchParams, trial?: TopicTrial, nested = false, wrote?: Set<string>): Promise<ApplyBatchResult> {
    const outcomes: CommandOutcomeRecord[] = []
    let statementFuelUsed = params.statementFuelUsed ?? 0
    let lastAuthor: Uint8Array | null = null
    let lastAuthorHex = ''
    let lastPrincipalHex = ''
    const hasPathSeals = this.#pathSeals.length > 0

    for (let factIndex = 0; factIndex < params.facts.length; factIndex++) {
      if (!trial && factIndex + 1 < params.facts.length) {
        const window = this.#window(params.facts, factIndex)
        if (window.length > 1) {
          // Trials run at once and only their canonical attempt is charged. Facts commit in log
          // order: a trial whose reads or writes an earlier commit changed, or whose gas checks
          // would not pass on the statement's fuel at its turn, folds again then, as does each
          // `null` fact. Later trials go on meanwhile; their reads of what commits are checked.
          const base = statementFuelUsed
          const runs = window.map((task, i) => task === null ? null : this.#applyBatch({ ...params, statementFuelUsed: base, facts: [params.facts[factIndex + i]!] }, task)
            .then(value => ({ ok: true as const, value }), (error: unknown) => ({ ok: false as const, error })))
          const changed = new Set<string>()
          try {
            for (let i = 0; i < window.length; i++) {
              const task = window[i]!, run = runs[i]!, fact = params.facts[factIndex + i]!
              try {
                const result = run === null ? null : await run
                // Slot records commute: only a trial's reads and its whole-topic writes can go stale
                const stale = task !== null && changed.size > 0 &&
                  (task.heads || [...task.reads, ...task.writes.filter(k => !isSlotKey(k))].some(k => changed.has(k)))
                if (task === null || result === null || stale || statementFuelUsed + task.need > this.#costSchedule.perStatementMaxFuel) {
                  const serial = await this.#applyBatch({ ...params, facts: [fact], statementFuelUsed }, undefined, true, changed)
                  statementFuelUsed = serial.statementFuelUsed
                  outcomes.push(...serial.outcomes)
                } else {
                  if (!result.ok) throw result.error
                  if (task.commit) {
                    task.commit()
                    for (const t of task.writes) changed.add(t)
                  }
                  for (const rec of result.value.outcomes) {
                    this.#outcomes.set(`${rec.factId}:${rec.partIndex}`, rec)
                    outcomes.push(rec)
                  }
                  statementFuelUsed += result.value.statementFuelUsed - base
                }
              } catch (error) {
                throw interruptionOf(error, computeFactId(fact), { facts: factIndex + i, outcomes, statementFuelUsed })
              }
            }
          } finally {
            // Nothing of a trial commits after an interruption, and none runs on past the batch
            await Promise.all(runs.filter((run): run is NonNullable<typeof run> => run !== null))
          }
          factIndex += window.length - 1
          continue
        }
      }
      const fact = params.facts[factIndex]!
      const factId = computeFactId(fact)
      // An import folds the family command it carries, as its author's, at the import's own place
      const imported = importedFactOf(fact)
      const writing = imported ?? fact
      const importedId = imported === null ? null : computeFactId(imported)
      const outcomesBefore = outcomes.length
      const fuelBefore = statementFuelUsed
      // Only a deterministic outcome of the fact is committed. Anything else that goes wrong while
      // folding it is a fault of this device (a missing content node, a crashed sandbox, a failed
      // fetch): the fold stops before it with nothing of it committed, and the fact stays pending
      // until a retry gets past the fault. Committing a refusal here would split replicas that
      // lack something from replicas that do not.
      try {
        // A fact this domain must not fold (another label, or parts writing several domains) is
        // refused on its own: the rest of the batch folds as usual, so no peer can stop a rebuild
        let refusal: string | null = null
        if (fact.label !== this.label) {
          refusal = `FLOW_RULE_VIOLATION:label ${fact.label} is not ${this.label}`
        } else if (imported === null && fact.target.kind === 'family' && !this.#isHome(fact.target)) {
          // A family command enters as itself only its home; every other log imports it
          refusal = `FAMILY_NOT_HOME:${factId}`
        } else if (imported !== null && imported.target.kind === 'family' && this.familyRootLogId !== undefined && imported.target.rootLogId !== this.familyRootLogId) {
          refusal = `FAMILY_IMPORT_TARGET:${importedId}`
        } else if (imported !== null && imported.target.kind === 'family' && (imported.target.logId ?? imported.target.rootLogId) === this.logId) {
          // A log's own command is never imported into it: held as itself, it never applies twice
          refusal = `FAMILY_IMPORT_OWN:${importedId}`
        } else if (this.#imported.has(importedId ?? (fact.target.kind === 'family' ? factId : ''))) {
          // A family fact folds once here: as the first import of it, never again by another
          // import of it or as itself (a checkpoint carries which were imported)
          refusal = `FAMILY_IMPORT_DUPLICATE:${importedId ?? factId}`
        } else if (writing.parts.length > 1) {
          // Single-domain write isolation (`cross_domain_write`, §3.4)
          const touchedDomains = new Set<string>()
          for (const part of writing.parts) {
            if (part.kind === 'command' || part.kind === 'upgrade') {
              touchedDomains.add(params.topicDomainLookup ? params.topicDomainLookup(part.topic) : this.domain)
            }
          }
          if (touchedDomains.size > 1) refusal = `CROSS_DOMAIN_WRITE:${[...touchedDomains].sort().join(',')}`
        }
        if (refusal === null && imported !== null) {
          // Importing is writing: the importer writes each topic as a joined member, never as a guest
          const importerHex = bytesToHex(fact.author)
          for (const part of imported.parts) {
            if (part.kind !== 'command') continue
            const standing = params.authority.guest?.(fact, part.topic, params.authorityPosition, fact.authorTime ?? params.statementTimeMs)
            if (standing !== undefined || !params.authority.can(importerHex, 'write', part.topic, params.authorityPosition)) {
              refusal = `UNAUTHORIZED_IMPORT:${part.topic}`
              break
            }
          }
        }
        if (refusal !== null) {
          for (let partIndex = 0; partIndex < writing.parts.length; partIndex++) {
            const part = writing.parts[partIndex]!
            if (part.kind === 'assertion' || part.kind === 'import') continue
            const rec: CommandOutcomeRecord = { factId, partIndex, topic: part.topic, status: 'rejected', reason: refusal, usage: ZERO_USAGE, totalFuel: 0 }
            if (!trial) this.#outcomes.set(`${factId}:${partIndex}`, rec)
            outcomes.push(rec)
          }
          continue
        }

        // A withdrawn fact folds as if it was never sent: no outcome, no state
        if (params.authority.withdrawn?.(factId, params.authorityPosition) === true) continue
        const intentId = computeIntentId(writing)
        if (writing.author !== lastAuthor) {
          lastAuthorHex = bytesToHex(writing.author)
          lastPrincipalHex = principalIdHexSync(writing.author)
          lastAuthor = writing.author
        }
        const authorHex = lastAuthorHex
        const authorPrincipalIdHex = lastPrincipalHex
        const effectiveTimeMs = fact.authorTime ?? params.statementTimeMs

        // Optimistic concurrency: a fact assuming a topic's last write is refused whole once it moved
        const failedAssumption = writing.assumes === undefined ? null : this.#failedAssumption(writing.assumes)
        if (failedAssumption !== null) {
          for (let partIndex = 0; partIndex < writing.parts.length; partIndex++) {
            const part = writing.parts[partIndex]!
            if (part.kind === 'assertion' || part.kind === 'import') continue
            const rec: CommandOutcomeRecord = { factId, partIndex, topic: part.topic, status: 'rejected', reason: failedAssumption, usage: ZERO_USAGE, totalFuel: 0 }
            if (!trial) this.#outcomes.set(`${factId}:${partIndex}`, rec)
            outcomes.push(rec)
          }
          continue
        }

        // Stage all parts of a multi-part SignedFact before committing so failure in any later part
        // rolls back earlier parts atomically (zero partial state or binding commits).
        const stagedState = new Map<string, unknown>()
        const stagedBindings = new Map<string, string>()
        const stagedDynamicTopics = new Set<string>()
        const stagedOutcomes: CommandOutcomeRecord[] = []
        let factFailed = false

        const getStagedState = (topic: string): unknown =>
          stagedState.has(topic) ? stagedState.get(topic) : this.#state.get(topic)
        const getStagedBinding = (topic: string): string | undefined =>
          stagedBindings.has(topic) ? stagedBindings.get(topic) : this.#bindings.get(topic)
        // Slots (`DomainProgram.slots`): what this fact wrote to each slots topic, merged into the
        // topic's state at its commit (a trial's appends land after those of facts committed first)
        const slotDeltas = new Map<string, SlotsDelta & { readonly slots: Readonly<Record<string, number>> }>()
        const slotsOfTopic = (topic: string): Readonly<Record<string, number>> | undefined => {
          const hash = getStagedBinding(topic)
          return hash === undefined ? undefined : this.#programs.get(hash)?.slots
        }
        const readWhole = (topic: string): void => {
          if (!trial) return
          trial.reads.add(topic)
          if (slotsOfTopic(topic) !== undefined) trial.reads.add(slotKey(topic))
        }
        /** A part's reduce on `topic`: a program with slots gets the state without them, and its result is merged. */
        const reduceStaged = async (prog: DomainProgram, topic: string, before: unknown, command: string, input: unknown, rctx: DomainFoldContext) => {
          const slots = prog.slots
          if (slots === undefined) {
            const res = await prog.reduce(cloneTopicState(before), command, input, rctx)
            if (res.append !== undefined && Object.values(res.append).some(r => r.length > 0)) throw new ProgramRejectedError('APPEND_UNDECLARED', topic)
            const d = slotDeltas.get(topic)
            if (d !== undefined) d.full = true
            return { res, next: res.keep === true ? before : res.state }
          }
          // It reads the rest of its state, never its slots
          trial?.reads.add(topic)
          const res = await prog.reduce(cloneTopicState(withoutSlots(before, slots)), command, input, rctx)
          const append = appendOf(res.append, slots, topic)
          if (res.keep !== true && isRecord(res.state) && Object.keys(slots).some(f => Object.hasOwn(res.state as object, f))) {
            throw new ProgramRejectedError('SLOT_IN_STATE', topic)
          }
          const next = withSlots(res.keep === true ? withoutSlots(before, slots) : res.state, before, append, slots, topic)
          let d = slotDeltas.get(topic)
          // A whole write earlier in the fact (a new dynamic topic, an upgrade) makes the fact's write whole
          if (d === undefined) slotDeltas.set(topic, d = { full: stagedState.has(topic), base: 'keep', append: new Map(), slots })
          if (res.keep !== true) d.base = { value: res.state }
          for (const [f, recs] of append) d.append.set(f, [...(d.append.get(f) ?? []), ...recs])
          return { res, next }
        }

        // The command's author is judged as if it wrote to this log, here (an import's guest counts as one)
        const standingOf: SignedFact = imported === null ? fact : { ...imported, target: fact.target }
        let updates: DomainFoldContext['updates'] | undefined
        for (let partIndex = 0; partIndex < writing.parts.length; partIndex++) {
          const part = writing.parts[partIndex]!
          if (part.kind === 'assertion' || part.kind === 'import') continue

          if (factFailed) {
            stagedOutcomes.push({
              factId,
              partIndex,
              topic: part.topic,
              status: 'rejected',
              reason: 'ATOMIC_FACT_SKIPPED_AFTER_FAILURE',
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            continue
          }

          if (!this.topics.has(part.topic) && !stagedDynamicTopics.has(part.topic)) {
            const template = this.instanceTemplate(part.topic)
            const matchedProgram = template === undefined ? this.resolvePrefixBinding(part.topic) : this.#bindings.get(template)
            if (matchedProgram !== undefined) {
              const allowed = template === undefined
                ? params.authority.can(authorHex, 'bind', part.topic, params.authorityPosition)
                : part.kind === 'command' && !params.authority.reservedTopic?.(part.topic, params.authorityPosition) &&
                  effectiveTimeMs >= (this.#boundSince.get(template) ?? 0) &&
                  this.#programs.get(matchedProgram)?.instanceCommands?.includes(part.command)
              if (!allowed) {
                stagedOutcomes.push({
                  factId,
                  partIndex,
                  topic: part.topic,
                  status: 'rejected',
                  reason: `UNAUTHORIZED_DYNAMIC_TOPIC_BIND:${part.topic}`,
                  usage: ZERO_USAGE,
                  totalFuel: 0,
                })
                factFailed = true
                continue
              }
              stagedDynamicTopics.add(part.topic)
              stagedBindings.set(part.topic, matchedProgram)
              stagedState.set(part.topic, {})
            } else {
              stagedOutcomes.push({
                factId,
                partIndex,
                topic: part.topic,
                status: 'rejected',
                reason: `UNKNOWN_TOPIC_IN_DOMAIN:${part.topic}`,
                usage: ZERO_USAGE,
                totalFuel: 0,
              })
              factFailed = true
              continue
            }
          }

          // Every replica checks the writer against the log's authority at the fact's position: a
          // sequencer (which cannot read an encrypted fact's inner author) is never what decides. A
          // key that has not joined (the oracle's `guest` answers nothing for a joined device) writes
          // as a member only where the page is open to it (`joins`: its write joins the page), else
          // only as a guest, even where `@anyone` holds `write` on the topic; a guest writes commands
          // only: never an upgrade, never a binding
          const standing = part.kind === 'command' ? params.authority.guest?.(standingOf, part.topic, params.authorityPosition, effectiveTimeMs) : undefined
          const joins = standing?.joins
          const guest = joins !== undefined ? undefined : standing
          const writer = joins !== undefined || (guest === undefined && (part.kind !== 'command' || params.authority.can(authorHex, 'write', part.topic, params.authorityPosition)))
          const account = standing !== undefined ? (standing.account ?? undefined) : params.authority.account?.(authorHex, params.authorityPosition)
          if (!writer && guest === undefined) {
            stagedOutcomes.push({
              factId,
              partIndex,
              topic: part.topic,
              status: 'rejected',
              reason: `UNAUTHORIZED_WRITE:${part.topic}`,
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            factFailed = true
            continue
          }

          // Resolve fuel budget from Datalog authority (§6.5)
          const resolvedBudget = params.authority.fuelBudget(authorHex, part.topic, params.authorityPosition)
          let rawBudget =
            resolvedBudget.mode === 'unmetered'
              ? this.#costSchedule.perFactMaxFuel
              : Math.min(resolvedBudget.max, this.#costSchedule.perFactMaxFuel)
          if (part.kind === 'command' && part.gasLimit !== undefined) {
            rawBudget = Math.min(rawBudget, part.gasLimit)
          }

          if (statementFuelUsed + rawBudget > this.#costSchedule.perStatementMaxFuel) {
            stagedOutcomes.push({
              factId,
              partIndex,
              topic: part.topic,
              status: 'rejected',
              reason: 'STATEMENT_GAS_LIMIT_EXCEEDED',
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            factFailed = true
            continue
          }
          // What this check needs of the statement's fuel, beyond what the fact's earlier parts used
          if (trial) trial.need = Math.max(trial.need, statementFuelUsed - (params.statementFuelUsed ?? 0) + rawBudget)

          const meter = new SovereignFuelMeter({
            budget: rawBudget,
            schedule: this.#costSchedule,
            unmetered: resolvedBudget.mode === 'unmetered',
            ...(this.#verificationMaxFuel !== undefined ? { verificationMaxFuel: this.#verificationMaxFuel } : {}),
          })

          updates ??= writing.parts.flatMap(p => p.kind === 'command' ? [{ topic: p.topic, command: p.command, input: p.input }] : [])
          const ctx: DomainFoldContext = {
            author: writing.author,
            authorHex,
            authorPrincipalIdHex,
            factId,
            intentId,
            commandId: writing.commandId ?? intentId,
            updates,
            updateIndex: writing.parts.slice(0, partIndex).filter(p => p.kind === 'command').length,
            content: writing.content ?? [],
            effectiveTimeMs,
            domain: this.domain,
            label: this.label,
            topic: part.topic,
            settled: params.isSettled,
            meter,
            authorityGrants: () => {
              const table = params.authority.grants?.(params.authorityPosition)
              // A key whose write joins an open page holds its role's words from this write on
              return joins === undefined || joins.words.length === 0 ? table : { ...(table ?? {}), [authorHex]: joins.words }
            },
            foldHeads: () => {
              const heads = this.foldHeads()
              if (!trial) return heads
              return {
                known: heads.known,
                get topics() { trial.heads = true; return heads.topics },
                get authors() { trial.heads = true; return heads.authors },
              }
            },
            topicPrograms: () => {
              if (stagedBindings.size === 0) return this.#bindings
              const merged = new Map(this.#bindings)
              for (const [t, h] of stagedBindings) merged.set(t, h)
              return merged
            },
            readableTopics: () => {
              const out: Record<string, unknown> = {}
              for (const t of stagedDynamicTopics.size ? [...this.topics, ...stagedDynamicTopics] : this.topics) {
                const raw = stagedState.has(t) ? stagedState.get(t) : this.#state.raw(t)
                if (!trial) registerTopicMirror(out, t, raw)
                // Capture the immutable version now. Copy it once, only when
                // accessed. Enumeration for serialization reads every value.
                Object.defineProperty(out, t, { enumerable: true, configurable: true, get() {
                  readWhole(t)
                  const copy = cloneTopicState(raw instanceof TopicPage ? raw.read() : raw)
                  Object.defineProperty(out, t, { value: copy, enumerable: true, configurable: true, writable: true })
                  return copy
                } })
              }
              return out
            },
            can: (action, resource, pHex) =>
              params.authority.can(pHex ?? authorHex, action, resource, params.authorityPosition),
            ...(guest !== undefined ? { guest } : {}),
            ...(account !== undefined ? { account } : {}),
            readTopic: targetTopic => {
              readWhole(targetTopic)
              if (this.topics.has(targetTopic) || stagedDynamicTopics.has(targetTopic)) return cloneTopicState(getStagedState(targetTopic))
              // Domain isolation (§3.3, §3.4): a domain reads only its own topics
              throw new FlowRuleViolationError(`Domain ${this.domain} cannot read topic ${targetTopic}`)
            },
            // Local views hold what this device registered: a durable fold reading them would give
            // each replica its own state. Only ephemeral topics and queries may read them.
            importLocalView: () => {
              throw new ProgramRejectedError('LOCAL_VIEW_IN_DURABLE_REDUCE', 'ctx.importLocalView is for ephemeral topics only')
            },
          }

          // The reducer works on a copy, so staged state stays intact until the part succeeds.
          const prevState = getStagedState(part.topic)

          let outcome: CommandOutcomeRecord
          try {
            if (part.kind === 'upgrade') {
              // Atomic in-app reducer upgrade + migration + verify(before, after) (§3.2, §6.1)
              if (!params.authority.can(authorHex, 'bind', part.topic, params.authorityPosition)) {
                throw new ProgramRejectedError(`UPGRADE_UNAUTHORIZED:${part.topic}`)
              }
              if (params.authority.isSealed('bind', part.topic, params.authorityPosition)) {
                throw new ProgramRejectedError(`UPGRADE_SEALED:${part.topic}`)
              }
              // The fact names the program: one this engine does not run is refused alike everywhere
              const nextProgram = this.#programs.get(part.newProgramHash)
              if (!nextProgram) throw new ProgramRejectedError(`UPGRADE_PROGRAM_MISSING:${part.newProgramHash}`)
              meter.charge('jsTicks', 10)
              const migrated = nextProgram.migrate
                ? await nextProgram.migrate(cloneTopicState(prevState), part.migrationInput, ctx)
                : prevState
              if (hasPathSeals) {
                const sealCheck = checkPathSeals(part.topic, prevState, migrated, this.#pathSeals)
                if (!sealCheck.ok) throw new ProgramRejectedError(sealCheck.reason)
              }
              if (nextProgram.verify && !(await nextProgram.verify(cloneTopicState(prevState), migrated, ctx))) {
                throw new ProgramRejectedError(`UPGRADE_POSTCONDITION_FAILED:${part.topic}`)
              }
              stagedBindings.set(part.topic, part.newProgramHash)
              const whole = slotDeltas.get(part.topic)
              if (whole !== undefined) whole.full = true
              stagedState.set(part.topic, migrated)
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: 'accepted',
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            } else {
              const progHash = getStagedBinding(part.topic)
              // The log binds the topic only after the command's author time: every replica answers
              // the same (the live fold holding the binding, the settled fold not yet), so the
              // command is refused and the fold goes on
              const since = stagedBindings.has(part.topic) ? undefined : this.#boundSince.get(part.topic)
              if (since !== undefined && effectiveTimeMs < since) throw new ProgramRejectedError(`TOPIC_UNBOUND_AT_TIME:${part.topic}`)
              const prog = progHash ? this.#programs.get(progHash) : undefined
              // The log bound the topic to this program: a device that does not have it cannot decide
              if (!prog) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${part.topic}@${progHash ?? 'unbound'}` })
              meter.charge('jsTicks', 5)
              const { res, next } = await reduceStaged(prog, part.topic, prevState, part.command, part.input, ctx)
              if (hasPathSeals) {
                const sealCheck = checkPathSeals(part.topic, prevState, next, this.#pathSeals)
                if (!sealCheck.ok) throw new ProgramRejectedError(sealCheck.reason)
              }
              if (prog.verify && !(await prog.verify(cloneTopicState(prevState), next, ctx))) {
                throw new ProgramRejectedError(`POSTCONDITION_FAILED:${part.topic}`)
              }
              stagedState.set(part.topic, next)
              // Derived applies (docs/PARALLEL_FOLDS.md): the writes this part staged for other topics
              // of the domain, applied right after it by their own programs, as its author, on its
              // meter. They are part of this part: its outcome covers them, and one refused refuses it.
              const applies = appliesOf(res.applies, part.topic)
              if (applies.length > 0 && res.continuation !== undefined) throw new ProgramRejectedError('APPLY_YIELDED', part.topic)
              const applyUpdates = [...ctx.updates]
              for (const target of applies) {
                if (!this.topics.has(target) && !stagedDynamicTopics.has(target)) throw new ProgramRejectedError(`UNKNOWN_TOPIC_IN_DOMAIN:${target}`)
                const targetStanding = params.authority.guest?.(standingOf, target, params.authorityPosition, effectiveTimeMs)
                const targetJoins = targetStanding?.joins
                const targetGuest = targetJoins !== undefined ? undefined : targetStanding
                if (targetJoins === undefined && targetGuest === undefined && !params.authority.can(authorHex, 'write', target, params.authorityPosition)) {
                  throw new ProgramRejectedError(`UNAUTHORIZED_WRITE:${target}`)
                }
                const targetSince = stagedBindings.has(target) ? undefined : this.#boundSince.get(target)
                if (targetSince !== undefined && effectiveTimeMs < targetSince) throw new ProgramRejectedError(`TOPIC_UNBOUND_AT_TIME:${target}`)
                const targetHash = getStagedBinding(target)
                const targetProg = targetHash ? this.#programs.get(targetHash) : undefined
                if (!targetProg) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${target}@${targetHash ?? 'unbound'}` })
                // A refusal reads the target too: a trial's commit checks it
                trial?.reads.add(target)
                const before = getStagedState(target)
                const applyInput = { command: 'applyFrom', arguments: { topic: part.topic } }
                applyUpdates.push({ topic: target, command: 'applyFrom', input: applyInput })
                const targetAccount = targetStanding !== undefined ? (targetStanding.account ?? undefined) : params.authority.account?.(authorHex, params.authorityPosition)
                const applyCtx: DomainFoldContext = {
                  author: ctx.author,
                  authorHex: ctx.authorHex,
                  authorPrincipalIdHex: ctx.authorPrincipalIdHex,
                  factId: ctx.factId,
                  intentId: ctx.intentId,
                  commandId: ctx.commandId,
                  updates: [...applyUpdates],
                  updateIndex: applyUpdates.length - 1,
                  content: ctx.content,
                  effectiveTimeMs: ctx.effectiveTimeMs,
                  domain: ctx.domain,
                  label: ctx.label,
                  topic: target,
                  settled: ctx.settled,
                  meter,
                  authorityGrants: () => {
                    const table = params.authority.grants?.(params.authorityPosition)
                    return targetJoins === undefined || targetJoins.words.length === 0 ? table : { ...(table ?? {}), [authorHex]: targetJoins.words }
                  },
                  foldHeads: () => ctx.foldHeads(),
                  topicPrograms: () => ctx.topicPrograms(),
                  readableTopics: () => ctx.readableTopics(),
                  can: (action, resource, pHex) => ctx.can(action, resource, pHex),
                  ...(targetGuest !== undefined ? { guest: targetGuest } : {}),
                  ...(targetAccount !== undefined ? { account: targetAccount } : {}),
                  readTopic: topic => ctx.readTopic(topic),
                  importLocalView: (d, v, k) => ctx.importLocalView(d, v, k),
                }
                meter.charge('jsTicks', 5)
                const { res: applied, next: appliedState } = await reduceStaged(targetProg, target, before, 'applyFrom', applyInput, applyCtx)
                // An apply is final: it neither yields nor applies further
                if (applied.continuation !== undefined || (applied.applies?.length ?? 0) > 0) throw new ProgramRejectedError('APPLY_NOT_FINAL', target)
                if (hasPathSeals) {
                  const sealCheck = checkPathSeals(target, before, appliedState, this.#pathSeals)
                  if (!sealCheck.ok) throw new ProgramRejectedError(sealCheck.reason)
                }
                if (targetProg.verify && !(await targetProg.verify(cloneTopicState(before), appliedState, applyCtx))) {
                  throw new ProgramRejectedError(`POSTCONDITION_FAILED:${target}`)
                }
                stagedState.set(target, appliedState)
              }
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: res.continuation !== undefined ? 'yielded' : 'accepted',
                ...(res.continuation !== undefined ? { continuation: res.continuation } : {}),
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            }
          } catch (err) {
            // A fault of this device: the batch stops before this fact (see the fact's `catch`)
            if (!isDeterministicOutcome(err)) throw err
            factFailed = true
            if (err instanceof SovereignFuelExhaustedError) {
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: 'fuel_exhausted',
                reason: err.message,
                usage: err.usage,
                totalFuel: err.totalFuel,
              }
            } else {
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: 'rejected',
                reason: err instanceof Error ? err.message : String(err),
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            }
          }

          statementFuelUsed += outcome.totalFuel
          stagedOutcomes.push(outcome)
        }

        if (!factFailed) {
          // What the fact writes: its parts' topics and their derived applies' (every one staged)
          const written = [...stagedState.keys()]
          // What a later trial compares its reads with: a slots topic whose part kept the rest of its
          // state wrote only its slots, which no part's reduce reads
          const writeKeys = written.flatMap(t => {
            const d = slotDeltas.get(t)
            if (d !== undefined && !d.full) return d.base === 'keep' ? [slotKey(t)] : d.append.size > 0 ? [t, slotKey(t)] : [t]
            return slotsOfTopic(t) !== undefined ? [t, slotKey(t)] : [t]
          })
          const commit = () => {
            // Commit all staged dynamic topics, topic states and bindings atomically
            for (const t of stagedDynamicTopics) (this.topics as Set<string>).add(t)
            for (const [t, nextVal] of stagedState) {
              const d = slotDeltas.get(t)
              if (d === undefined || d.full) {
                this.#state.set(t, nextVal)
                continue
              }
              // On the state as committed now: the same as `nextVal` serially, and after a trial
              // the slot records of facts committed since it ran come first
              const now = this.#state.get(t)
              this.#state.set(t, withSlots(d.base === 'keep' ? withoutSlots(now, d.slots) : d.base.value, now, d.append, d.slots, t))
            }
            for (const [t, nextHash] of stagedBindings) this.#bindings.set(t, nextHash)
            for (const t of written) {
              this.#lastOps.set(t, factId)
              this.#commitment.topic(t)
            }
            for (const k of writeKeys) wrote?.add(k)
            if (written.length > 0) {
              this.#authorLastOps.set(authorPrincipalIdHex, { opId: factId, authorTimestampMs: effectiveTimeMs })
              this.#commitment.author(authorPrincipalIdHex)
            }
            if (importedId !== null) {
              this.#imported.add(importedId)
              this.#commitment.imported(importedId)
            }
          }
          if (trial) {
            trial.writes = writeKeys
            trial.commit = commit
          } else commit()
        }

        for (const rec of stagedOutcomes) {
          const finalRec: CommandOutcomeRecord = factFailed && (rec.status === 'accepted' || rec.status === 'yielded')
            ? {
                factId: rec.factId,
                partIndex: rec.partIndex,
                topic: rec.topic,
                status: 'rejected',
                reason: 'ATOMIC_FACT_ROLLED_BACK',
                usage: rec.usage,
                totalFuel: rec.totalFuel,
              }
            : rec
          if (!trial) this.#outcomes.set(`${factId}:${finalRec.partIndex}`, finalRec)
          outcomes.push(finalRec)
        }
      } catch (err) {
        // Nothing of this fact was committed (its parts commit together, after the last one)
        if (err instanceof TopicPageMiss) {
          // No part has committed. A storage miss consumes no statement
          // fuel and never becomes a deterministic rejection.
          try {
            await err.page.hydrate()
            statementFuelUsed = fuelBefore
            outcomes.length = outcomesBefore
            factIndex--
            continue
          } catch (failure) {
            throw interruptionOf(failure, factId, { facts: factIndex, outcomes: outcomes.slice(0, outcomesBefore), statementFuelUsed: fuelBefore })
          }
        }
        throw interruptionOf(err, factId, { facts: factIndex, outcomes: outcomes.slice(0, outcomesBefore), statementFuelUsed: fuelBefore })
      }
    }

    if (!trial && !nested && params.isSettled && params.height !== undefined) {
      this.#settledHeight = params.height
    }
    return { outcomes, statementFuelUsed }
  }

  /**
   * Unified Fork Primitive (§8.4):
   * Supports BOTH `local` (possibly provisional, including unsynced offline writes for `simulate`/`forkSql`)
   * and `settled` cuts!
   */
  /**
   * An engine in exactly this one's state, to go on from separately (a settled prefix kept apart
   * from the provisional facts applied on top of it). Topic states are shared: commands never
   * change a state in place (a reducer gets a copy, and the result replaces the state), unless a
   * fee policy might, in which case they are copied.
   */
  clone(): DomainFoldEngine {
    const copy = new DomainFoldEngine({
      domain: this.domain,
      label: this.label,
      isDefaultDomain: this.isDefaultDomain,
      topics: [...this.topics],
      logId: this.logId,
      ...(this.familyRootLogId !== undefined ? { familyRootLogId: this.familyRootLogId } : {}),
      costSchedule: this.#costSchedule,
      ...(this.#verificationMaxFuel !== undefined ? { verificationMaxFuel: this.#verificationMaxFuel } : {}),
    })
    for (const [hash, prog] of this.#programs) copy.#programs.set(hash, prog)
    for (const [topic, hash] of this.#bindings) copy.#bindings.set(topic, hash)
    for (const [topic, ms] of this.#boundSince) copy.#boundSince.set(topic, ms)
    for (const [prefix, hash] of this.#prefixBindings) copy.#prefixBindings.set(prefix, hash)
    copy.#state = this.#state.snapshot()
    copy.#commitment = this.#commitment.clone()
    for (const [key, outcome] of this.#outcomes) copy.#outcomes.set(key, outcome)
    for (const [topic, factId] of this.#lastOps) copy.#lastOps.set(topic, factId)
    for (const [author, head] of this.#authorLastOps) copy.#authorLastOps.set(author, head)
    for (const id of this.#imported) copy.#imported.add(id)
    copy.#pathSeals.push(...this.#pathSeals)
    copy.#settledHeight = this.#settledHeight
    return copy
  }

  fork(options: {
    readonly parentLogId: string
    readonly scope: ForkScope
    readonly lifetime: ForkLifetime
    readonly baseCut: ForkBaseCut
    readonly following: 'none' | 'all' | { readonly domain: string }
  }): { readonly engine: DomainFoldEngine; readonly descriptor: ForkDescriptor } {
    const selectedTopics =
      typeof options.scope === 'object' && 'topic' in options.scope
        ? [options.scope.topic]
        : [...this.topics]
    const child = new DomainFoldEngine({
      domain: this.domain,
      label: this.label,
      isDefaultDomain: this.isDefaultDomain,
      topics: selectedTopics,
      logId: this.logId,
      ...(this.familyRootLogId !== undefined ? { familyRootLogId: this.familyRootLogId } : {}),
      costSchedule: this.#costSchedule,
      ...(this.#verificationMaxFuel !== undefined ? { verificationMaxFuel: this.#verificationMaxFuel } : {}),
    })
    for (const [, prog] of this.#programs.entries()) child.registerProgram(prog)
    if (!(typeof options.scope === 'object' && 'topic' in options.scope)) {
      for (const [prefix, hash] of this.#prefixBindings) child.bindPrefix(prefix, hash)
    }
    for (const t of selectedTopics) {
      const b = this.#bindings.get(t)
      if (b !== undefined) child.bindInitial(t, b, this.#state.raw(t))
      const lastOp = this.#lastOps.get(t)
      if (lastOp !== undefined) child.#lastOps.set(t, lastOp)
    }
    for (const [author, head] of this.#authorLastOps) child.#authorLastOps.set(author, head)
    for (const id of this.#imported) child.#imported.add(id)
    for (const s of this.#pathSeals) {
      if (selectedTopics.includes(s.topic)) child.addPathSeal(s)
    }
    return {
      engine: child,
      descriptor: {
        scope: options.scope,
        lifetime: options.lifetime,
        baseCut: options.baseCut,
        parentLogId: options.parentLogId,
        parentHeight: this.#settledHeight,
        provisional: options.baseCut === 'local',
        following: options.following,
        stateRoot: child.computeStateRoot(),
      },
    }
  }
}

export interface ThreeWayMergeConflict<Row> {
  readonly key: string
  readonly base: Row | undefined
  readonly ours: Row | undefined
  readonly theirs: Row | undefined
}

/**
 * Dolt-style 3-way row state merge over keyed/prolly-indexed tables (§8.5).
 * Non-conflicting edits on disjoint keys or identical edits merge automatically;
 * divergent edits on the same key are surfaced cleanly as conflicts.
 */
export function threeWayRowMerge<Row>(
  base: ReadonlyMap<string, Row>,
  ours: ReadonlyMap<string, Row>,
  theirs: ReadonlyMap<string, Row>,
): {
  readonly merged: ReadonlyMap<string, Row>
  readonly conflicts: readonly ThreeWayMergeConflict<Row>[]
} {
  const allKeys = new Set<string>([...base.keys(), ...ours.keys(), ...theirs.keys()])
  const merged = new Map<string, Row>()
  const conflicts: ThreeWayMergeConflict<Row>[] = []

  for (const key of [...allKeys].sort()) {
    const b = base.get(key)
    const o = ours.get(key)
    const t = theirs.get(key)
    const oChanged = !canonicalEqual(b, o)
    const tChanged = !canonicalEqual(b, t)
    if (!oChanged && !tChanged) {
      if (b !== undefined) merged.set(key, b)
    } else if (oChanged && !tChanged) {
      if (o !== undefined) merged.set(key, o)
    } else if (!oChanged && tChanged) {
      if (t !== undefined) merged.set(key, t)
    } else if (canonicalEqual(o, t)) {
      if (o !== undefined) merged.set(key, o)
    } else {
      conflicts.push({ key, base: b, ours: o, theirs: t })
    }
  }

  return { merged, conflicts }
}
