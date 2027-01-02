/**
 * The `settled-sequence` lane's runtime (docs/SOVEREIGN_DOMAINS.md §2, §3, §7): per domain, the
 * certificates held, the chain of batches settled so far, and the guard no verifier passes.
 *
 * Every certificate is judged by the pinned program its binding names, in the strict sandbox. The
 * runtime decides only which certificate to ask about next, and applies an answer only when it
 * extends the chain by exactly the batch that was asked about.
 *
 * ## Advancing
 * The next batch is the certificate at `height + 1` over the current head. It waits, and nothing is
 * decided, while the authority domain is not final through the batch's authority cut, or while this
 * replica does not hold a fact it names (`missing`). A batch over another history, or a second one at
 * a settled height, is a conflict: proof that the certifying members broke their fault bound. What
 * was settled stays, nothing more settles under that step, and the two certificates are kept as evidence
 * (`conflicts`) until the log's signers name another orderer.
 *
 * ## Bindings
 * Under one step of the log's signers, a binding judges from the height after the batch whose authority
 * cut includes its rotation. So the members who certify a height are known from the settled prefix
 * alone, before the batch is seen.
 *
 * ## Steps
 * A step may name who orders from then on, and every step needs a first batch of its own, which says by its
 * `prev` where it goes on. Once a step is known, nothing made under an earlier one settles but the
 * batches that lead to its first one (`#way`). Until that one comes, whoever orders under the step
 * settles what it holds of the earlier ones, so that nothing it was shown is lost. Where the first batch
 * goes on from below what is settled here, the replica goes back to it (`#goBack`) if it may
 * (`SequenceInput.mayGiveUp`), or its person said so (`follow`). Else nothing more settles (`back`).
 *
 * ## The guard (`sequenceViolation`)
 * The height rises by one or stays; the settled order is the batch's own, less what it may leave out;
 * no settled or refused fact is decided again; only held facts are named, dated from the lane's segment on
 * and not after the batch. A violating answer changes nothing and is reported.
 */
import { bytesToHex, NO_STEP, perfCount, sameStep, sha256Sync, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { cachedPinnedWasm, callPinnedWasm } from '@chronolog/materializer/pinned-wasm'
import { encodeVerifierCall, type VerifierHeldFact } from './finality-call.js'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { MAX_VERIFIER_OUTPUT_BYTES, PINNED_OPTIONS, prepareProgram, verifierFuelBudget, type FinalityVerifierReport, type SequenceViolationRule } from './finality-runtime.js'
import {
  certificateProblem, certificateSigners, decodeSequenceOutput, encodeCertificateEvidence, encodeHeaderEvidence, encodeSequenceContext, encodeSequenceState, MAX_CERTIFICATE_BYTES, sequenceBatchDigest, sequenceGenesis, sequenceHeader, sequenceHeaderProblem, sequencePolicyProblem,
  type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequenceDecision, type SequenceHeader, type SequencePolicy,
} from './settled-sequence.js'

/** A lane verifier's program: its ref and where its bytes come from. */
export interface SequenceProgram {
  readonly name: string
  readonly ref: string
  load(): Promise<Uint8Array>
}

/** One finality binding of the lane, as the authority domain states it. */
export interface SequenceBinding {
  /** Its position in the authority domain. */
  readonly from: number
  readonly policy: SequencePolicy
  /** How far behind its own time a batch's rules can be; absent: the policy's window (`TopicSettings.rulesMs`). */
  readonly rulesMs?: number
  readonly program: SequenceProgram
  /** The log's last step at that position, or the decision of the place itself about who orders it (`namedBindings`). Every header under it names it, so nobody can hide one. */
  readonly step: StepName
  /** The digest of the batch that this step names to go on from: nothing else follows that one. */
  readonly after?: string
}

/** One stretch of a domain's history on this lane, in the authority domain's positions. */
export interface SequenceSegment {
  readonly from: number
  /** How far the authority goes that it orders under (the next lane's `from` - 1), or +Infinity: its last batch is the first whose authority cut gets there, whatever the dates of its facts. */
  readonly until: number
  readonly bindings: readonly SequenceBinding[]
}

export interface SequenceInput {
  readonly segment: SequenceSegment
  /** Every held fact of the domain the lane may order (none an earlier lane segment decided). */
  readonly held: readonly VerifierHeldFact[]
  /** The authority domain's final cut. */
  readonly ceiling: number
  /**
   * Whether `id` names an entry that is no fact for any replica: its body was withdrawn by the log, or
   * is junk no key opens. A batch naming one goes on without it, instead of waiting for it for good.
   */
  readonly isVoid?: (id: string) => boolean
  /** Whether this device certifies batches under `policy`. */
  readonly certifies?: (policy: SequencePolicy) => boolean
  /** Whether this device may give up by itself a batch it settled, and those above it. */
  readonly mayGiveUp?: (batch: HeldSince) => boolean
  /** The bindings the authority states now, in every segment (`sequenceBindingRef`): what settled under another one goes with its step. */
  readonly standing?: ReadonlySet<string>
  /** The rules themselves: a batch settled, and these bindings are known from it on. Their steps stand in the chain, so none goes back but by `after`. */
  readonly settled?: (batch: SettledBatch) => readonly SequenceBinding[]
  /** Whether nothing more settles for now, whatever is held. */
  readonly stays?: () => boolean
}

/** Where a chain ends: a batch's height and digest. */
export interface ChainEnd { readonly height: number; readonly head: string }

export interface HeldCertificate { readonly digest: string; readonly certificate: SequenceCertificate }

/** Two valid certificates that cannot both stand: the members that signed both are proven faulty. */
export interface SequenceConflict {
  readonly domain: string
  readonly height: number
  readonly a: SequenceCertificate
  readonly b: SequenceCertificate
  /** Members both certificates carry a signature of. */
  readonly signers: readonly string[]
  /** The bindings both are valid under: only those stop. */
  readonly by: readonly string[]
}

/** Why the chain does not advance now. */
export type SequenceWait =
  | { readonly kind: 'certificate' }
  | { readonly kind: 'authority'; readonly throughMs: number }
  | { readonly kind: 'facts'; readonly missing: readonly string[] }
  | { readonly kind: 'program' }
  | { readonly kind: 'conflict' }
  /** The first batch under the last step goes on from this height, over another batch than the one settled here after it: this device's person says whether it goes back (`follow`). */
  | { readonly kind: 'back'; readonly height: number }
  | { readonly kind: 'closed' }
  /** A certificate came that names a step no binding here has, later than the last one or another in its place: the facts that made it are missing, unless the certificate is a forgery. */
  | { readonly kind: 'step'; readonly step: StepName }
  /** This device certifies the batches of a private domain whose key it does not hold: it orders nothing (`LogSession.finality`). */
  | { readonly kind: 'key' }
  /** This device certifies the batches of a domain whose policy asks for the application's state, and does not know it here yet (`LogSession.attachAppState`; `error`: why the host has none). */
  | { readonly kind: 'app-state'; readonly error?: string }

/** One settled batch, as decided: what a local store keeps so that a reopen verifies nothing twice. */
export interface SettledBatch extends SequenceChain {
  /** The binding that judged it (`sequenceBindingRef`). */
  readonly bindingRef: string
  readonly order: readonly string[]
  readonly since: Since
}

/** When a device got a batch: by its count of the time it was in touch (`ContactClock`), and by its own clock. */
export interface Since { readonly contactMs: number; readonly atMs: number }

/** What a device weighs before it gives a batch up, or all that its checkpoint stands for: since when it has it, and the authority it was made under. */
export interface HeldSince { readonly authorityMs: number; readonly since: Since }

const NEVER: Since = { contactMs: 0, atMs: 0 }

/** Where a chain starts on this replica: genesis, or a checkpoint's position. */
export interface SequenceBase {
  readonly chain: SequenceChain
  /** Ids settled at or before it that a fact still taken here may carry. */
  readonly settled: readonly string[]
  /** The binding that judged its last batch (`sequenceBindingRef`); null before the first. */
  readonly bindingRef: string | null
  /** Since when this device has had it, or the oldest batch it replaced here. */
  readonly since?: Since
}

/** A domain's decision record on this lane. */
export interface SequenceRecord {
  readonly chain: SequenceChain
  /** Ids settled past the base, in order. */
  readonly order: readonly string[]
  /** For each of them the authority cut of the batch that settled it. */
  readonly cuts: readonly number[]
  /** For each of them that batch's time: the one that counts, whatever date its author gave it. */
  readonly times: readonly number[]
  /** For each of them the floor of that batch: nothing dated before it settles any more. */
  readonly floors: readonly number[]
  readonly refused: ReadonlySet<string>
  readonly waiting: SequenceWait
  readonly conflicts: readonly SequenceConflict[]
  /** The binding that judges the next height, with where it is in force from. */
  readonly active: SequenceBinding | null
  /** Whether a batch under the last step settled here: until then its orderer owes one, also with no facts. */
  readonly begun: boolean
  /** The chain started over, to go on from further back: its segments are decided again from the first. */
  readonly wentBack?: true
  /** The lane segments that ended here, by their last author time: how much of `order` was settled by then. */
  readonly ends: ReadonlyMap<number, number>
}

/**
 * Why `d` may not be applied to a chain at `before`, or null. `batch` is the batch asked about (null:
 * none, only refusals may come of it) and `digest` its digest; `proposal` the undecided held facts by
 * id, with their times, and `named` the batch's ids as held facts, in its order.
 */
export function sequenceViolation(before: SequenceChain, d: SequenceDecision, asked: {
  readonly certificate: SequenceCertificate | null
  readonly digest: string | null
  readonly named: readonly string[]
  readonly proposal: ReadonlyMap<string, number>
}): { readonly rule: SequenceViolationRule; readonly detail: string } | null {
  const stays = d.chain.height === before.height
  if (stays ? d.chain.head !== before.head || d.chain.atMs !== before.atMs || d.chain.authorityMs !== before.authorityMs || d.chain.floorMs !== before.floorMs || d.chain.stateKey !== before.stateKey : false) {
    return { rule: 'chain', detail: `height ${before.height} answered with another chain` }
  }
  if (stays && d.order.length > 0) return { rule: 'height', detail: `${d.order.length} facts settled at height ${before.height} again` }
  if (!stays) {
    if (asked.certificate === null || d.chain.height !== before.height + 1) return { rule: 'height', detail: `height ${d.chain.height} after ${before.height}` }
    const { batch } = asked.certificate
    if (batch.height !== d.chain.height || batch.prev !== before.head || d.chain.head !== asked.digest || d.chain.atMs !== batch.atMs || d.chain.authorityMs !== batch.authorityMs
      || d.chain.stateKey !== (batch.stateBefore?.key ?? before.stateKey)) {
      return { rule: 'chain', detail: `height ${d.chain.height} is not the batch asked about` }
    }
    if (batch.atMs <= before.atMs || batch.authorityMs < before.authorityMs || d.chain.floorMs < before.floorMs) return { rule: 'chain', detail: 'the batch does not go on in time' }
  }
  // The settled facts are the batch's, in its order, each once
  let at = 0
  for (const id of d.order) {
    const t = asked.proposal.get(id)
    if (t === undefined) return { rule: asked.named.includes(id) ? 'decided-changed' : 'not-held', detail: `${id} is not open to a decision` }
    while (at < asked.named.length && asked.named[at] !== id) at++
    if (at === asked.named.length) return { rule: 'order', detail: `${id} is not where the batch names it` }
    at++
    if (t < d.chain.floorMs) return { rule: 'order', detail: `${id} at ${t} is late: the floor is ${d.chain.floorMs}` }
    if (t > d.chain.atMs) return { rule: 'order', detail: `${id} at ${t} is dated after its batch, ${d.chain.atMs}` }
  }
  const settled = new Set(d.order)
  for (const id of d.refused) {
    if (settled.has(id)) return { rule: 'decided-changed', detail: `${id} settled and refused` }
    if (!asked.proposal.has(id)) return { rule: 'not-held', detail: `refused ${id} is not open to a decision` }
  }
  return null
}

const REFS = new WeakMap<SequenceBinding, string>()

/** A binding's identity: its position, policy and program. */
export function sequenceBindingRef(b: SequenceBinding): string {
  let ref = REFS.get(b)
  if (ref === undefined) REFS.set(b, ref = bytesToHex(sha256Sync(encodeKernelCbor({ from: Number.isFinite(b.from) ? b.from : null, policy: b.policy, rulesMs: b.rulesMs ?? b.policy.windowMs, program: b.program.ref, step: b.step }))))
  return ref
}

export interface SequenceRuntimeOptions {
  readonly logId: string
  /** Program bytes already at hand, by ref. */
  readonly programBytes?: ReadonlyMap<string, Uint8Array>
  /** A program finished loading, or a certificate held back can be judged: decide `domain` again. */
  readonly onReady?: (domain: string) => void
  readonly onReport?: (report: FinalityVerifierReport) => void
  /** A batch settled (a store keeps it). */
  readonly onSettled?: (domain: string, batch: SettledBatch) => void
  /** These batches, from the lowest, are settled here no more: the chain goes on from below them. */
  readonly onGivenUp?: (domain: string, batches: readonly SettledBatch[], end: SequenceChain) => void
  /** The chain goes on from below its base, and this device follows: the domain has to be read again from its start. */
  readonly onStartOver?: (domain: string) => void
  /** When a batch that settles now came. */
  readonly since?: () => Since
}

/** A certificate held, with the bindings it is valid under (`sequenceBindingRef`). */
interface Held { readonly certificate: SequenceCertificate; readonly digest: string; readonly by: readonly string[] }

interface Entry {
  base: SequenceBase
  chain: SequenceChain
  /** The binding that judged the batch the chain ends with. */
  bindingRef: string | null
  /** By height: every valid certificate held, by digest. */
  readonly certificates: Map<number, Map<string, Held>>
  /** The entries that these name; null: not asked for since the last of them went. */
  named: Set<string> | null
  /** The first batch held under each step, by the step's hash: the one that goes on from another step's. */
  readonly firsts: Map<string, Held>
  /** The highest batch held under each step, by the step's hash. */
  readonly tips: Map<string, Held>
  /** The settled batch's digest, by height (past the base). */
  readonly heads: Map<number, string>
  /** Every batch settled past the base, from the lowest. */
  readonly batches: SettledBatch[]
  /** The step whose orderer this device's person said to follow, by its hash. */
  followed: string | null
  /** Whether the base settled under an earlier step than the last. */
  outdated: boolean
  /** A height at or below the base that a batch under the last step goes on from; null: none was shown. */
  under: number | null
  order: string[]
  readonly cuts: number[]
  readonly times: number[]
  readonly floors: number[]
  settled: Set<string>
  refused: Set<string>
  conflicts: SequenceConflict[]
  waiting: SequenceWait
  active: { readonly binding: SequenceBinding; readonly start: SequenceChain } | null
  /** The last step known here when the chain was last decided. */
  last: StepName | null
  /** Certificates no known binding certifies yet (a rotation may still name their members). */
  unjudged: SequenceCertificate[]
  /** Settled batches a store gave back, by height: applied without judging them again. */
  restored: Map<number, SettledBatch>
  /** What the last look for late facts saw. */
  lateKey: string
  /** `SequenceRecord.ends`: heights go on across a domain's lane segments. */
  readonly ends: Map<number, number>
  record: SequenceRecord | null
}

/** `SequenceRuntime.#way`. */
type Way = ReadonlyMap<number, string> | { readonly back: number } | 'missing' | null

/** The most certificates kept that no known binding certifies, per domain. */
const MAX_UNJUDGED = 64

export type CertificateResult = 'added' | 'known' | 'conflict' | 'unjudged' | 'invalid'

export class SequenceRuntime {
  readonly #options: SequenceRuntimeOptions
  readonly #domains = new Map<string, Entry>()
  readonly #reports: FinalityVerifierReport[] = []
  readonly #loading = new Set<string>()

  constructor(options: SequenceRuntimeOptions) { this.#options = options }

  reports(): readonly FinalityVerifierReport[] { return this.#reports.slice() }

  #report(r: FinalityVerifierReport): void {
    this.#reports.push(r)
    if (this.#reports.length > 64) this.#reports.shift()
    if (r.code === 'FINALITY_VERIFIER_VIOLATION') perfCount('finality.violations')
    try { this.#options.onReport?.(r) } catch { /* A listener's failure is its own */ }
  }

  #entry(domain: string): Entry {
    let e = this.#domains.get(domain)
    if (e === undefined) this.#domains.set(domain, e = freshEntry({ chain: sequenceGenesis(this.#options.logId, domain), settled: [], bindingRef: null }))
    return e
  }

  /** Whether anything of this lane is held for `domain`. */
  has(domain: string): boolean { return this.#domains.has(domain) }

  /** Hold nothing of `domain` any more. */
  forget(domain: string): void { this.#domains.delete(domain) }

  /** Start `domain`'s chain at a checkpoint's position (or genesis again): certificates past it are kept. */
  startAt(domain: string, base: SequenceBase): void {
    const old = this.#domains.get(domain)
    const e = freshEntry(base)
    for (const [height, held] of old?.certificates ?? []) if (height > base.chain.height) for (const h of held.values()) this.#hold(domain, e, h)
    e.unjudged = old?.unjudged ?? []
    e.last = old?.last ?? null
    e.followed = old?.followed ?? null
    // What settled here before settles as it did, where the chain still has it
    for (const b of old?.batches ?? []) if (b.height > base.chain.height) e.restored.set(b.height, b)
    this.#domains.set(domain, e)
  }

  /** Settled batches this device's own store kept, before the first evaluation. */
  restore(domain: string, batches: readonly SettledBatch[]): void {
    const e = this.#entry(domain)
    for (const b of batches) if (b.height > e.chain.height) e.restored.set(b.height, b)
  }

  /** Put back a certificate this device's own store holds, with the bindings it was judged valid under (none: it still has to be judged). */
  restoreCertificate(c: SequenceCertificate, by: readonly string[]): void {
    const e = this.#entry(c.domain)
    if (by.length === 0) { e.unjudged.push(c); return }
    if (c.batch.height > e.base.chain.height) this.#hold(c.domain, e, { certificate: c, digest: sequenceBatchDigest(c.logId, c.domain, c.batch), by })
  }

  /** Whether a certificate held here names `id`: the entry has its place then, whatever became of its author's rights since. */
  names(domain: string, id: string): boolean {
    const e = this.#domains.get(domain)
    if (e === undefined) return false
    e.named ??= new Set([...e.certificates.values()].flatMap(at => [...at.values()].flatMap(h => h.certificate.batch.ids)))
    return e.named.has(id)
  }

  /** Whether certificates wait here for a binding that certifies them: also the next one, where it was judged before the binding was known that it comes under. */
  holdsUnjudged(domain: string): boolean {
    const e = this.#domains.get(domain)
    return e !== undefined && (e.unjudged.length > 0 || this.#passedOver(e).length > 0)
  }

  /** Those held at the next height that weren't judged under the binding in force there. */
  #passedOver(e: Entry): Held[] {
    if (e.active === null) return []
    const ref = sequenceBindingRef(e.active.binding)
    return [...e.certificates.get(e.chain.height + 1)?.values() ?? []].filter(h => !h.by.includes(ref))
  }

  /** The bindings a held certificate is valid under (what a store keeps with it). */
  validUnder(c: SequenceCertificate): readonly string[] {
    return this.#domains.get(c.domain)?.certificates.get(c.batch.height)?.get(sequenceBatchDigest(c.logId, c.domain, c.batch))?.by ?? []
  }

  certificates(domain: string): readonly SequenceCertificate[] {
    const e = this.#domains.get(domain)
    return e === undefined ? [] : [...e.certificates].sort(([a], [b]) => a - b).flatMap(([, byDigest]) => [...byDigest.values()].map(h => h.certificate))
  }

  /** Whether the lane segment that ends at `until` was closed here. */
  ended(domain: string, until: number): boolean { return this.#domains.get(domain)?.ends.has(until) === true }

  /** The last batch held of the chain that counts here: the one under the last step, else the one that goes on from what is settled; undefined at the base. */
  #tip(e: Entry): Held | undefined {
    return (e.last === null ? undefined : e.tips.get(e.last.hash)) ?? this.#onward(e)
  }

  /** The last batch of those that go on from what is settled without a gap. */
  #onward(e: Entry): Held | undefined {
    let at = e.certificates.get(e.chain.height)?.get(e.chain.head), { height, head } = e.chain
    for (;;) {
      const next = [...e.certificates.get(++height)?.values() ?? []].find(h => h.certificate.batch.prev === head)
      if (next === undefined) return at
      at = next
      head = next.digest
    }
  }

  /** The lowest batch held of the chain that ends with `h`, down to one that is settled here, and whether nothing is missing below it. */
  #lowest(e: Entry, h: Held): { readonly height: number; readonly joins: boolean } {
    for (let at = h;;) {
      const { height, prev } = at.certificate.batch, below = height - 1
      if (prev === (below === e.base.chain.height ? e.base.chain.head : e.heads.get(below))) return { height, joins: true }
      const next = e.certificates.get(below)?.get(prev)
      if (next === undefined) return { height, joins: false }
      at = next
    }
  }

  /** Whether the chain that ends with `from` goes through `at`. */
  #passes(e: Entry, from: Held, at: ChainEnd): boolean {
    for (let h: Held | undefined = from; h !== undefined; h = e.certificates.get(h.certificate.batch.height - 1)?.get(h.certificate.batch.prev)) {
      const { height, prev } = h.certificate.batch
      if (height === at.height) return h.digest === at.head
      if (height === at.height + 1) return prev === at.head
      if (height < at.height) return false
      // From here down it is the chain settled here
      if (h.digest === e.heads.get(height)) return at.head === e.heads.get(at.height)
    }
    return false
  }

  /** How far the certificates held reach without a gap, whether or not they can settle yet. */
  reach(domain: string): ChainEnd {
    const e = this.#entry(domain), tip = this.#tip(e), end = tip !== undefined && this.#lowest(e, tip).joins ? tip : this.#onward(e)
    return end === undefined ? { height: e.chain.height, head: e.chain.head } : { height: end.certificate.batch.height, head: end.digest }
  }

  /** The batch settled here at `height`, or the last one below it: what this replica names when it asks for those above. */
  settledAt(domain: string, height: number): ChainEnd {
    const { base, chain, heads } = this.#entry(domain)
    if (height >= chain.height) return { height: chain.height, head: chain.head }
    // Below the base nothing is known here: a head that is nobody's gets everything from there on
    if (height < base.chain.height) return { height, head: NO_STEP.hash }
    return { height, head: heads.get(height) ?? base.chain.head }
  }

  /**
   * The height to ask past for the rest of the chain that ends at `tip`; null if nothing of it is missing, or nothing more
   * comes. `asked` is the height last asked past. After a step a chain may branch off far below, and no reader knows
   * where: each ask goes twice as deep under the lowest batch held of it.
   */
  lacks(domain: string, tip: ChainEnd | null, asked: number): number | null {
    const e = this.#entry(domain), floor = e.base.chain.height
    if (tip === null) return null
    // A chain that ends at or below the base counts only if it is the last step's
    if (tip.height <= floor) return e.outdated && e.under === null && tip.height > 0 && tip.head !== e.base.chain.head && asked >= tip.height ? tip.height - 1 : null
    const held = e.certificates.get(tip.height)?.get(tip.head)
    if (held === undefined) return asked >= tip.height ? tip.height - 1 : null
    const { height, joins } = this.#lowest(e, held)
    return joins || height - 1 <= floor || asked < height - 1 ? null : Math.max(floor, height - 2 - 2 * (tip.height - height))
  }

  /** The certificates held that contradict one another. */
  evidence(domain: string): readonly HeldCertificate[] {
    const out = new Map<string, SequenceCertificate>()
    for (const { a, b } of this.#domains.get(domain)?.conflicts ?? []) for (const c of [a, b]) out.set(sequenceBatchDigest(c.logId, c.domain, c.batch), c)
    return [...out].map(([digest, certificate]) => ({ digest, certificate }))
  }

  /** The certificates above `height` of the chain that counts here, from below. */
  chain(domain: string, height: number): readonly HeldCertificate[] {
    const e = this.#entry(domain), out: HeldCertificate[] = []
    for (let h = this.#tip(e); h !== undefined && h.certificate.batch.height > height; h = e.certificates.get(h.certificate.batch.height - 1)?.get(h.certificate.batch.prev)) out.push({ digest: h.digest, certificate: h.certificate })
    return out.reverse()
  }

  /** The height past which somebody whose chain ends at `theirs` lacks certificates of the chain that counts here; null if they have it. */
  owes(domain: string, theirs: ChainEnd | null): number | null {
    const e = this.#entry(domain), floor = e.base.chain.height, tip = this.#tip(e)
    if (tip === undefined || tip.digest === theirs?.head) return null
    if (theirs === null) return floor
    if (theirs.height <= floor || this.#passes(e, tip, theirs)) return theirs.height
    const held = e.certificates.get(theirs.height)?.get(theirs.head), { step, height } = tip.certificate.batch
    // It has all of this chain and more, or another one under the same step
    if (held === undefined ? theirs.height >= height : sameStep(held.certificate.batch.step, step) || this.#passes(e, held, { height, head: tip.digest })) return null
    const first = e.firsts.get(step.hash)
    return first === undefined ? floor : Math.min(theirs.height, first.certificate.batch.height - 1)
  }

  /**
   * The certificates a replica whose chain reaches `from` lacks, by height: those above it, another
   * batch than its own at its height, and every pair that contradicts (evidence it may not have).
   */
  after(domain: string, from: ChainEnd): readonly HeldCertificate[] {
    const e = this.#domains.get(domain)
    if (e === undefined) return []
    const out = new Map(this.evidence(domain).map(c => [c.digest, c.certificate]))
    for (const [height, held] of e.certificates) for (const [digest, h] of held) {
      if (height > from.height || (height === from.height && digest !== from.head)) out.set(digest, h.certificate)
    }
    return [...out].map(([digest, certificate]) => ({ digest, certificate })).sort((a, b) => a.certificate.batch.height - b.certificate.batch.height)
  }

  /**
   * Take one certificate from any source: judged by the verifier under every binding known, kept when
   * one certifies it. One none does yet waits (a rotation this replica has not decided may name its
   * members) and is judged again by `rejudge`.
   */
  async take(c: SequenceCertificate, bindings: readonly SequenceBinding[]): Promise<CertificateResult> {
    if (certificateProblem(c) !== null || c.logId !== this.#options.logId) return 'invalid'
    const e = this.#entry(c.domain)
    const digest = sequenceBatchDigest(c.logId, c.domain, c.batch)
    if (c.batch.height <= e.base.chain.height && c.batch.height > 0 && e.outdated && e.last !== null && sameStep(c.batch.step, e.last) && c.batch.height - 1 < (e.under ?? Number.POSITIVE_INFINITY)) {
      const { last } = e
      for (const b of bindings) if (sameStep(b.step, last) && await this.#certifies(c, b)) {
        const now = this.#entry(c.domain)
        if (now.base !== e.base) return 'known'
        now.under = Math.min(now.under ?? Number.POSITIVE_INFINITY, c.batch.height - 1)
        now.record = null
        return 'added'
      }
      return 'invalid'
    }
    if (c.batch.height <= e.base.chain.height || e.certificates.get(c.batch.height)?.has(digest) === true) return 'known'
    const by: string[] = []
    for (const b of bindings) if (await this.#certifies(c, b)) by.push(sequenceBindingRef(b))
    if (by.length > 0) {
      const now = this.#entry(c.domain)
      const before = now.conflicts.length
      this.#hold(c.domain, now, { certificate: c, digest, by })
      return now.conflicts.length > before ? 'conflict' : 'added'
    }
    if (!e.unjudged.some(h => sequenceBatchDigest(h.logId, h.domain, h.batch) === digest)) {
      e.unjudged.push(c)
      // The lowest heights are what settles next: past the bound, the highest goes
      if (e.unjudged.length > MAX_UNJUDGED) e.unjudged = e.unjudged.sort((a, b) => a.batch.height - b.batch.height).slice(0, MAX_UNJUDGED)
    }
    return 'unjudged'
  }

  /** Judge the certificates held back again, under the bindings known now; returns those now kept. */
  async rejudge(domain: string, bindings: readonly SequenceBinding[]): Promise<readonly SequenceCertificate[]> {
    const e = this.#domains.get(domain)
    if (e === undefined) return []
    const waiting = [...e.unjudged, ...this.#passedOver(e).map(h => { this.#drop(e, h); return h.certificate })]
    e.unjudged = []
    const kept: SequenceCertificate[] = []
    for (const c of waiting) if (['added', 'conflict'].includes(await this.take(c, bindings))) kept.push(c)
    return kept
  }

  async #certifies(c: SequenceCertificate, b: SequenceBinding): Promise<boolean> {
    let compiled
    try { compiled = await prepareProgram(b.program, this.#options.programBytes?.get(b.program.ref)) } catch (err) {
      this.#unavailable(c.domain, b, err)
      return false
    }
    const genesis = sequenceGenesis(c.logId, c.domain)
    const out = this.#call(c.domain, b, compiled, genesis, genesis, encodeHeaderEvidence(sequenceHeader(c.batch), c.proof), [], [], Number.POSITIVE_INFINITY, true)
    return out !== null && out !== 'host' && 'valid' in out && out.valid
  }

  #hold(domain: string, e: Entry, h: Held): void {
    const { height } = h.certificate.batch
    let at = e.certificates.get(height)
    if (at === undefined) e.certificates.set(height, at = new Map<string, Held>())
    if (at.has(h.digest)) return
    // Two batches one binding's members certified at one height: they broke their fault bound
    const other = [...at.values()].find(o => o.by.some(ref => h.by.includes(ref)))
    at.set(h.digest, h)
    if (e.named !== null) for (const id of h.certificate.batch.ids) e.named.add(id)
    if (height > (e.tips.get(h.certificate.batch.step.hash)?.certificate.batch.height ?? -1)) e.tips.set(h.certificate.batch.step.hash, h)
    e.record = null
    if (other !== undefined) this.#conflict(domain, e, height, other.certificate, h.certificate, other.by.filter(ref => h.by.includes(ref)))
    // One that goes on from two batches after its step lies too, at whatever heights: each is known as a first once the batch below it is held
    const below = e.certificates.get(height - 1)?.get(h.certificate.batch.prev)
    if (below !== undefined) this.#first(domain, e, below, h)
    for (const above of e.certificates.get(height + 1)?.values() ?? []) if (above.certificate.batch.prev === h.digest) this.#first(domain, e, h, above)
  }

  /** Let go of a certificate that never settles. */
  #drop(e: Entry, h: Held): void {
    const { height, step } = h.certificate.batch
    e.certificates.get(height)!.delete(h.digest)
    e.named = null
    if (e.firsts.get(step.hash)?.digest === h.digest) e.firsts.delete(step.hash)
    if (e.tips.get(step.hash)?.digest !== h.digest) return
    e.tips.delete(step.hash)
    for (let below = height; below > e.base.chain.height && !e.tips.has(step.hash); below--) {
      const next = [...e.certificates.get(below)?.values() ?? []].find(o => sameStep(o.certificate.batch.step, step))
      if (next !== undefined) e.tips.set(step.hash, next)
    }
  }

  #first(domain: string, e: Entry, below: Held, h: Held): void {
    const { step } = h.certificate.batch
    if (sameStep(below.certificate.batch.step, step)) return
    const other = e.firsts.get(step.hash)
    if (other === undefined) e.firsts.set(step.hash, h)
    else if (other.digest !== h.digest) {
      const [a, b] = other.certificate.batch.height < h.certificate.batch.height ? [other, h] : [h, other]
      this.#conflict(domain, e, a.certificate.batch.height, a.certificate, b.certificate, [...new Set([...a.by, ...b.by])])
    }
  }

  #conflict(domain: string, e: Entry, height: number, a: SequenceCertificate, b: SequenceCertificate, by: readonly string[]): void {
    if (e.conflicts.some(x => x.b === b)) return
    const policy = e.active?.binding.policy
    const signers = policy === undefined ? [] : certificateSigners(policy, a.proof).filter(s => certificateSigners(policy, b.proof).includes(s))
    e.conflicts = [...e.conflicts, { domain, height, a, b, signers, by }]
    e.record = null
    perfCount('finality.sequence.conflicts')
  }

  #unavailable(domain: string, b: SequenceBinding, err: unknown): void {
    this.#report({ code: 'FINALITY_PROGRAM_UNAVAILABLE', domain, from: b.from, program: b.program.ref, rule: 'load', detail: err instanceof Error ? err.message : String(err) })
  }

  /** The binding that judges the height after the chain's under `step`: the last one the chain passed, or the step's own. */
  #activate(e: Entry, known: readonly SequenceBinding[], step: StepName): SequenceBinding {
    const under = known.filter(b => sameStep(b.step, step))
    const next = under.findLast(b => b.from - 1 <= e.chain.authorityMs) ?? under[0]!
    if (e.active === null || sequenceBindingRef(e.active.binding) !== sequenceBindingRef(next)) {
      e.active = { binding: next, start: e.chain }
      e.record = null
    } else if (e.active.binding !== next) e.active = { ...e.active, binding: next }
    return next
  }

  /**
   * How the batches held lead from the chain to the first one under `last`, by height; or the height that one goes on from below the
   * chain's end (`back`). `missing` while a batch below that one is not held.
   *
   * While no batch under `last` is held it is null, but for whoever orders now (`leads`): the longest way of batches the earlier
   * orderers certified, through a contradiction too, since neither of two batches is the better one.
   */
  #way(e: Entry, { step: last, after }: SequenceBinding, leads: boolean, rules: boolean): Way {
    if (after !== undefined) {
      const next = [...e.certificates.get(e.chain.height + 1)?.values() ?? []].find(h => h.certificate.batch.prev === after && sameStep(h.certificate.batch.step, last))
      return next === undefined ? 'missing' : new Map([[e.chain.height + 1, next.digest]])
    }
    let any = false, back: number | null = null
    for (const [, held] of [...e.certificates].sort(([a], [b]) => a - b)) for (const h of held.values()) {
      if (!sameStep(h.certificate.batch.step, last)) continue
      any = true
      const path = new Map<number, string>()
      let at: Held | undefined = h
      while (at !== undefined) {
        const batch: SequenceBatch = at.certificate.batch, below: number = batch.height - 1, { prev } = batch
        path.set(batch.height, at.digest)
        if (below === e.chain.height && prev === e.chain.head) return path
        // It goes past the base: where it branches off isn't held here
        if (below === e.base.chain.height && below > 0 && prev !== e.base.chain.head) { back = below - 1; break }
        if (below < e.chain.height && prev === (below === e.base.chain.height ? e.base.chain.head : e.heads.get(below))) { back = below; break }
        at = e.certificates.get(below)?.get(prev)
      }
      if (back !== null && !rules) return { back }
      back = null
    }
    if (any || !leads) return any ? 'missing' : null
    const below = new Map<string, Held>()
    let reached = new Set([e.chain.head]), tip: Held | undefined
    for (let height = e.chain.height + 1; reached.size > 0; height++) {
      const next = [...e.certificates.get(height)?.values() ?? []].filter(h => reached.has(h.certificate.batch.prev)).sort((a, b) => (a.digest < b.digest ? -1 : 1))
      for (const h of next) below.set(h.digest, h)
      tip = next[0] ?? tip
      reached = new Set(next.map(h => h.digest))
    }
    const path = new Map<number, string>()
    for (let at = tip; at !== undefined; at = below.get(at.certificate.batch.prev)) path.set(at.certificate.batch.height, at.digest)
    return path.size === 0 ? null : path
  }

  /** Go back to where the last step's first batch goes on, however long what lies above has been here: this device's person said so. */
  follow(domain: string): void {
    const e = this.#entry(domain)
    e.followed = e.last?.hash ?? null
  }

  /** Whether they said so of the last step. */
  follows(domain: string): boolean {
    const { followed, last } = this.#entry(domain)
    return followed !== null && followed === last?.hash
  }

  /** What the chain starts from here. */
  base(domain: string): SequenceBase { return this.#entry(domain).base }

  /** The binding that judged the batch `id` settled in here; undefined where none past the base did. */
  settledUnder(domain: string, id: string): string | undefined { return this.#entry(domain).batches.find(b => b.order.includes(id))?.bindingRef }

  /** The ids batches of earlier steps name that are not on the chain settled here, in the order they were in. */
  leftOut(domain: string): readonly string[] {
    const e = this.#entry(domain), out: string[] = []
    for (const [height, held] of [...e.certificates].sort(([a], [b]) => a - b)) for (const h of held.values()) {
      if (h.digest !== e.heads.get(height) && (e.last === null || !sameStep(h.certificate.batch.step, e.last))) out.push(...h.certificate.batch.ids)
    }
    return out
  }

  /** The batches settled above `height`, from the lowest. */
  settledAbove(domain: string, height: number): readonly SettledBatch[] { return this.#entry(domain).batches.filter(b => b.height > height) }

  /** Give up what is settled above `height`. The chain starts at its base again, and what stays settles as it did. */
  #goBack(domain: string, e: Entry, height: number): SequenceRecord {
    const stays = e.batches.filter(b => b.height <= height), given = e.batches.slice(stays.length)
    const { certificates, firsts, tips, conflicts, unjudged, last, followed, under } = e
    const fresh = { ...freshEntry(e.base), certificates, firsts, tips, conflicts, unjudged, last, followed, under }
    for (const b of stays) fresh.restored.set(b.height, b)
    this.#domains.set(domain, fresh)
    perfCount('finality.sequence.givenUp', given.length)
    this.#options.onGivenUp?.(domain, given, stays.at(-1) ?? e.base.chain)
    return { ...this.#record(fresh, fresh.waiting, false), wentBack: true }
  }

  /** Settle every batch that can settle now; returns the domain's record. */
  evaluate(domain: string, input: SequenceInput): SequenceRecord {
    const e = this.#entry(domain)
    const aliases = new Map<string, VerifierHeldFact>()
    for (const f of input.held) { aliases.set(f.id, f); for (const a of f.aliases) aliases.set(a, f) }
    const open = (f: VerifierHeldFact) => !e.settled.has(f.id) && !e.refused.has(f.id) && f.t >= input.segment.from
    // Those the next lane has to decide: dated after this one and not settled by it
    const ofNext = (f: VerifierHeldFact) => f.t > input.segment.until
    const before = e.waiting
    const goesBy = (bindings: readonly SequenceBinding[]) => {
      const known = bindings.filter((b, i) => i === 0 || b.from - 1 <= input.ceiling), last = known.at(-1)!
      e.last = last.step
      return { known, last, single: sameStep(known[0]!.step, last.step), ofLast: new Set(known.filter(b => sameStep(b.step, last.step)).map(sequenceBindingRef)) }
    }
    let { known, last, single, ofLast } = goesBy(input.segment.bindings)
    const begun = () => single || (e.bindingRef !== null && ofLast.has(e.bindingRef))
    e.outdated = !single && e.base.bindingRef !== null && !ofLast.has(e.base.bindingRef)
    // What settled under a step that is none of the log's any more goes with it
    const { standing } = input, follows = e.followed === last.step.hash
    const orphan = standing === undefined || e.batches.length === 0 || standing.has(e.batches.at(-1)!.bindingRef) ? undefined : e.batches.find(b => !standing.has(b.bindingRef))
    if (orphan !== undefined) {
      if (follows || input.mayGiveUp?.(orphan) === true) {
        return this.#goBack(domain, e, orphan.height - 1)
      }
      this.#activate(e, known, last.step)
      e.waiting = { kind: 'back', height: orphan.height - 1 }
      return this.#record(e, before, begun())
    }
    // The signers named the batch that the last step goes on from: what stands after it counts no more, whatever its orderer made of it
    const from = begun() ? undefined : last.after, at = from === undefined ? undefined : from === e.base.chain.head ? e.base.chain.height : [...e.heads].find(([, head]) => head === from)?.[0]
    if (at !== undefined && at < e.chain.height) return this.#goBack(domain, e, at)
    let way: Way | undefined
    const turn = (): void => {
      if (input.settled === undefined) return
      ({ known, last, single, ofLast } = goesBy(input.settled(e.batches.at(-1)!)))
      way = undefined
    }
    for (;;) {
      if (e.ends.has(input.segment.until)) { e.waiting = { kind: 'closed' }; break }
      const height = e.chain.height + 1, at = e.certificates.get(height)
      if (last.after !== e.chain.head && input.stays?.() === true) { this.#activate(e, known, last.step); e.waiting = { kind: 'certificate' }; break }
      // The batch of an earlier step, or the first of the last one, that settles next
      let named: Held | undefined
      if (!begun()) {
        named = last.after === e.chain.head ? undefined : at?.get(e.restored.get(height)?.head ?? '')
        if (named === undefined) {
          if (way === undefined) way = e.outdated && e.under !== null ? { back: e.under } : this.#way(e, last, input.certifies?.(last.policy) === true, input.settled !== undefined)
          if (way !== null && way !== 'missing') {
            if ('back' in way) {
              const { back } = way, past = back < e.base.chain.height
              const lowest = past ? { authorityMs: e.base.chain.authorityMs, since: e.base.since ?? NEVER } : e.batches.find(b => b.height === back + 1)
              if (lowest !== undefined && (follows || input.mayGiveUp?.(lowest) === true)) {
                if (!past) return this.#goBack(domain, e, back)
                this.#options.onStartOver?.(domain)
              }
              this.#activate(e, known, last.step)
              e.waiting = { kind: 'back', height: way.back }
              break
            }
            named = at?.get(way.get(height) ?? '')
          }
        }
      }
      const step = named?.certificate.batch.step ?? last.step
      const binding = this.#activate(e, known, known.some(b => sameStep(b.step, step)) ? step : last.step), { start } = e.active!
      const ref = sequenceBindingRef(binding)
      // A contradicted height settles nothing more under its step
      if ((named === undefined || sameStep(step, last.step)) && e.conflicts.some(c => c.height <= height && c.by.includes(ref))) { e.waiting = { kind: 'conflict' }; break }
      // The lane ends with the batch whose authority cut passes its last author time
      if (e.chain.authorityMs >= input.segment.until) {
        for (const f of input.held) if (open(f) && !ofNext(f)) e.refused.add(f.id)
        e.ends.set(input.segment.until, e.order.length)
        // The next segment on this lane starts under its own first binding
        e.active = null
        e.record = null
        continue
      }
      const next = begun() ? [...at?.values() ?? []].find(h => h.by.includes(ref)) : named?.by.includes(ref) === true ? named : undefined
      if (next === undefined) {
        const step = e.unjudged.map(c => c.batch.step).find(s => !input.segment.bindings.some(b => sameStep(b.step, s)))
        e.waiting = step !== undefined ? { kind: 'step', step } : { kind: 'certificate' }
        break
      }
      const { batch } = next.certificate
      if (batch.prev !== e.chain.head) {
        // Certified over another history than the settled one: the batch below it is contradicted
        const below = [...e.certificates.get(e.chain.height)?.values() ?? []].find(h => h.digest === e.chain.head)
        if (e.chain.height > start.height) this.#conflict(domain, e, e.chain.height, below?.certificate ?? next.certificate, next.certificate, [ref])
        this.#drop(e, next)
        continue
      }
      if (batch.authorityMs > input.ceiling) { e.waiting = { kind: 'authority', throughMs: batch.authorityMs }; break }
      const kept = e.restored.get(height)
      if (kept !== undefined && kept.head === next.digest && kept.bindingRef === ref && kept.order.every(id => aliases.has(id) && open(aliases.get(id)!))) {
        this.#apply(domain, e, binding, { height, head: next.digest, atMs: kept.atMs, authorityMs: kept.authorityMs, floorMs: kept.floorMs, stateKey: kept.stateKey }, kept.order, [], true)
        turn()
        continue
      }
      const missing = batch.ids.filter(id => !aliases.has(id) && !e.settled.has(id) && input.isVoid?.(id) !== true)
      if (missing.length > 0) { e.waiting = { kind: 'facts', missing }; break }
      const compiled = this.#compiled(domain, binding)
      if (compiled === null) { e.waiting = { kind: 'program' }; break }
      const ids = batch.ids.flatMap(id => aliases.get(id)?.id ?? [])
      const candidates = new Set(ids)
      const held = input.held.filter(f => candidates.has(f.id) || (open(f) && f.t < batch.atMs))
      const proposal = held.filter(open)
      const out = this.#call(domain, binding, compiled, start, e.chain, encodeCertificateEvidence(next.certificate), held, proposal, input.ceiling, false)
      if (out === 'host') { e.waiting = { kind: 'program' }; break }
      const decision = out !== null && 'decision' in out ? this.#guard(domain, e, binding, out.decision, next, ids, proposal) : null
      if (decision === null || decision.chain.height !== height) {
        // Certified by members of another binding, or an answer the guard refused: it never settles
        this.#drop(e, next)
        continue
      }
      this.#apply(domain, e, binding, decision.chain, decision.order, decision.refused, false)
      turn()
    }
    // A fact that came after the batch that closed its window is refused with no new evidence
    const closed = e.ends.has(input.segment.until)
    if (!closed && e.active !== null && e.chain.height > 0) {
      const late = input.held.filter(f => open(f) && f.t < e.chain.atMs)
      const key = `${e.chain.height}:${late.map(f => f.id).sort().join(',')}`
      if (late.length > 0 && key !== e.lateKey) {
        const { binding, start } = e.active
        const compiled = this.#compiled(domain, binding)
        if (compiled !== null) {
          const out = this.#call(domain, binding, compiled, start, e.chain, null, late, late, input.ceiling, false)
          if (out !== 'host') e.lateKey = key
          const d = out !== null && out !== 'host' && 'decision' in out ? this.#guard(domain, e, binding, out.decision, null, [], late) : null
          for (const id of d?.refused ?? []) { e.refused.add(id); e.record = null }
        }
      }
    } else if (closed) {
      for (const f of input.held) if (open(f) && !ofNext(f)) { e.refused.add(f.id); e.record = null }
    }
    return this.#record(e, before, begun())
  }

  #record(e: Entry, before: SequenceWait, begun: boolean): SequenceRecord {
    if (e.record === null || JSON.stringify(before) !== JSON.stringify(e.waiting)) {
      e.record = { chain: e.chain, order: e.order.slice(), cuts: e.cuts.slice(), times: e.times.slice(), floors: e.floors.slice(), refused: new Set(e.refused), waiting: e.waiting, conflicts: e.conflicts, active: e.active?.binding ?? null, begun, ends: new Map(e.ends) }
    }
    return e.record
  }

  /** The batch settled at the chain's height; undefined before the first, or where its certificate is not held (a checkpoint's position). */
  lastBatch(domain: string): SequenceBatch | undefined {
    const { chain, certificates } = this.#entry(domain)
    return certificates.get(chain.height)?.get(chain.head)?.certificate.batch
  }

  /** The settled height, and the binding that judged its batch (what a checkpoint records). */
  position(domain: string): { readonly chain: SequenceChain; readonly bindingRef: string | null } {
    const e = this.#entry(domain)
    return { chain: e.chain, bindingRef: e.bindingRef }
  }

  #apply(domain: string, e: Entry, binding: SequenceBinding, chain: SequenceChain, order: readonly string[], refused: readonly string[], restored: boolean): void {
    e.chain = chain
    e.bindingRef = sequenceBindingRef(binding)
    e.heads.set(chain.height, chain.head)
    for (const id of order) { e.order.push(id); e.cuts.push(chain.authorityMs); e.times.push(chain.atMs); e.floors.push(chain.floorMs); e.settled.add(id) }
    for (const id of refused) e.refused.add(id)
    e.record = null
    const kept = e.restored.get(chain.height), batch = restored && kept !== undefined ? kept : { ...chain, bindingRef: e.bindingRef, order: [...order], since: this.#options.since?.() ?? NEVER }
    e.batches.push(batch)
    e.restored.delete(chain.height)
    perfCount('finality.sequence.batches')
    if (!restored) this.#options.onSettled?.(domain, batch)
  }

  #guard(domain: string, e: Entry, b: SequenceBinding, d: SequenceDecision, asked: Held | null, named: readonly string[], proposal: readonly VerifierHeldFact[]): SequenceDecision | null {
    const violation = sequenceViolation(e.chain, d, { certificate: asked?.certificate ?? null, digest: asked?.digest ?? null, named, proposal: new Map(proposal.map(f => [f.id, f.t])) })
    if (violation === null) return d
    this.#report({ code: 'FINALITY_VERIFIER_VIOLATION', domain, from: b.from, program: b.program.ref, rule: violation.rule, detail: violation.detail })
    return null
  }

  #compiled(domain: string, b: SequenceBinding) {
    const ready = cachedPinnedWasm(b.program.ref, PINNED_OPTIONS)
    if (ready !== undefined) return ready
    const key = `${domain}\0${b.program.ref}`
    if (!this.#loading.has(key)) {
      this.#loading.add(key)
      void prepareProgram(b.program, this.#options.programBytes?.get(b.program.ref)).then(
        () => { this.#loading.delete(key); this.#options.onReady?.(domain) },
        (err: unknown) => { this.#loading.delete(key); this.#unavailable(domain, b, err) },
      )
    }
    return null
  }

  #call(domain: string, b: SequenceBinding, compiled: NonNullable<ReturnType<typeof cachedPinnedWasm>>, start: SequenceChain, chain: SequenceChain,
    evidence: Uint8Array | null, held: readonly VerifierHeldFact[], proposal: readonly VerifierHeldFact[], ceiling: number, check: boolean) {
    if (evidence !== null && evidence.length > MAX_CERTIFICATE_BYTES) return null
    const input = encodeVerifierCall({
      state: chain.height === start.height ? new Uint8Array() : encodeSequenceState(chain), evidence, decide: true,
      context: encodeSequenceContext(this.#options.logId, domain, b.policy, b.step, b.from, start, b.rulesMs), ceiling, held, proposal: proposal.map(f => f.id).sort(), ...(check ? { check: true } : {}),
    })
    perfCount('finality.verifierCalls')
    const out = callPinnedWasm(compiled, 'verify_finality', input, { kind: 'verifier', maxInstructions: verifierFuelBudget(input.length), result: 'bytes', maxOutputBytes: MAX_VERIFIER_OUTPUT_BYTES })
    perfCount('finality.fuel', out.instructions)
    const none = (rule: FinalityVerifierReport['rule'], detail: string): null => {
      this.#report({ code: 'FINALITY_VERIFIER_NO_DECISION', domain, from: b.from, program: b.program.ref, rule, detail })
      return null
    }
    // The host refused memory: its fault, not the program's answer
    if (!out.ok) return out.reason === 'memory' ? 'host' as const : none(out.reason, `${out.instructions} instructions`)
    try { return decodeSequenceOutput(out.result as Uint8Array) } catch (err) { return none('output', err instanceof Error ? err.message : String(err)) }
  }
}

/** Who certified a header, as the domain's authority states it: `epoch` is the binding's position (`SequenceBinding.from`). */
export interface HeaderCheck {
  readonly logId: string
  readonly domain: string
  readonly policy: SequencePolicy
  /** `SequenceBinding.rulesMs`. */
  readonly rulesMs?: number
  readonly epoch: number
  /** The step of that binding (`SequenceBinding.step`). A header under another one is an error of its own (`SEQUENCE_STEP_OTHER`): the caller may not know the log's last step yet. */
  readonly step: StepName
  readonly header: SequenceHeader
  readonly proof: Uint8Array
}

/**
 * Whether `proof` certifies `header` under a binding, by the pinned verifier, from these bytes alone:
 * neither the batch's ids nor the chain below it are needed. `digest` is the batch's (the `prev` of
 * the next one). That the binding is the one in force at that height is the caller's to know.
 */
export async function checkSequenceHeader(check: HeaderCheck, program: SequenceProgram = SEQUENCE_PROGRAM): Promise<{ readonly valid: boolean; readonly digest: string }> {
  const { logId, domain, policy, rulesMs, epoch, step, header, proof } = check
  const problem = sequencePolicyProblem(policy) ?? sequenceHeaderProblem(header) ?? (proof.length + 320 > MAX_CERTIFICATE_BYTES ? 'proof' : null)
  if (problem !== null) throw new Error(`SEQUENCE_HEADER_INVALID: ${problem}`)
  if (!sameStep(header.step, step)) throw new Error(`SEQUENCE_STEP_OTHER: the header names step ${header.step.number} (${header.step.hash}), and the binding step ${step.number} (${step.hash})`)
  const compiled = await prepareProgram(program, undefined)
  const input = encodeVerifierCall({
    state: new Uint8Array(), evidence: encodeHeaderEvidence(header, proof), decide: true, check: true,
    context: encodeSequenceContext(logId, domain, policy, step, epoch, sequenceGenesis(logId, domain), rulesMs), ceiling: Number.POSITIVE_INFINITY, held: [], proposal: [],
  })
  const out = callPinnedWasm(compiled, 'verify_finality', input, { kind: 'verifier', maxInstructions: verifierFuelBudget(input.length), result: 'bytes', maxOutputBytes: MAX_VERIFIER_OUTPUT_BYTES })
  if (!out.ok) throw new Error(`SEQUENCE_HEADER_UNCHECKED: ${out.reason}`)
  const answer = decodeSequenceOutput(out.result as Uint8Array)
  if (!('valid' in answer)) throw new Error('FINALITY_OUTPUT_INVALID: check')
  return answer
}

function freshEntry(base: SequenceBase): Entry {
  return {
    base, chain: base.chain, bindingRef: base.bindingRef, certificates: new Map(), named: null, firsts: new Map(), tips: new Map(), heads: new Map(), batches: [], followed: null, outdated: false, under: null, order: [], cuts: [], times: [], floors: [], settled: new Set(base.settled), refused: new Set(), conflicts: [], waiting: { kind: 'certificate' },
    active: null, last: null, unjudged: [], restored: new Map(), lateKey: '', ends: new Map(), record: null,
  }
}
