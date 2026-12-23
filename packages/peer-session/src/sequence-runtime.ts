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
 * was settled stays, nothing more settles, and the two certificates are kept as evidence
 * (`conflicts`) until governance names the position to go on from (`SequencePolicy.start`).
 *
 * ## Bindings
 * A binding judges from the height after the batch whose authority cut includes its rotation, or from
 * the position its `start` names. So the members who certify a height are known from the settled
 * prefix alone, before the batch is seen.
 *
 * ## The guard (`sequenceViolation`)
 * The height rises by one or stays; the settled order is the batch's own, less what it may leave out;
 * no settled or refused fact is decided again; only held facts are named, dated within the lane's
 * segment and the authority's cut. A violating answer changes nothing and is reported.
 */
import { bytesToHex, perfCount, sha256Sync } from '@chronolog/canonical'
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
  readonly program: SequenceProgram
  /**
   * How often the log was taken from its signers by a recovery before this binding (0: never). Every header under it
   * names the number, so nobody can hide a recovery, and of two headers at one height that with the higher number is the later.
   */
  readonly recovery: number
}

/** One stretch of a domain's history on this lane, in the authority domain's positions. */
export interface SequenceSegment {
  readonly from: number
  /** The last author time it orders (the next lane's `from` - 1), or +Infinity. */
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
}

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
  | { readonly kind: 'start'; readonly height: number }
  | { readonly kind: 'closed' }
  /** A certificate came that names a later recovery than any known here: the acts of that recovery are missing, unless the certificate is a forgery. */
  | { readonly kind: 'recovery'; readonly recovery: number }
  /** This device certifies the batches of a private domain whose key it does not hold: it orders nothing (`LogSession.finality`). */
  | { readonly kind: 'key' }
  /** This device certifies the batches of a domain whose policy asks for the application's state, and does not know it here yet (`LogSession.attachAppState`; `error`: why the host has none). */
  | { readonly kind: 'app-state'; readonly error?: string }

/** One settled batch, as decided: what a local store keeps so that a reopen verifies nothing twice. */
export interface SettledBatch extends SequenceChain {
  /** The binding that judged it (`sequenceBindingRef`). */
  readonly bindingRef: string
  readonly order: readonly string[]
}

/** Where a chain starts on this replica: genesis, or a checkpoint's position. */
export interface SequenceBase {
  readonly chain: SequenceChain
  /** Ids settled at or before it that a fact still taken here may carry. */
  readonly settled: readonly string[]
  /** The start of the binding in force there. */
  readonly bindingRef: string | null
}

/** A domain's decision record on this lane. */
export interface SequenceRecord {
  readonly chain: SequenceChain
  /** Ids settled past the base, in order. */
  readonly order: readonly string[]
  /** For each of them the authority cut of the batch that settled it. */
  readonly cuts: readonly number[]
  readonly refused: ReadonlySet<string>
  readonly waiting: SequenceWait
  readonly conflicts: readonly SequenceConflict[]
  /** The binding that judges the next height, with where it is in force from. */
  readonly active: SequenceBinding | null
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
    if (t > d.chain.authorityMs) return { rule: 'past-ceiling', detail: `${id} at ${t} is past the batch's authority cut ${d.chain.authorityMs}` }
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
  if (ref === undefined) REFS.set(b, ref = bytesToHex(sha256Sync(encodeKernelCbor({ from: Number.isFinite(b.from) ? b.from : null, policy: b.policy, program: b.program.ref, recovery: b.recovery }))))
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
}

/** A certificate held, with the bindings it is valid under (`sequenceBindingRef`). */
interface Held { readonly certificate: SequenceCertificate; readonly digest: string; readonly by: readonly string[] }

interface Entry {
  base: SequenceBase
  chain: SequenceChain
  /** By height: every valid certificate held, by digest. */
  readonly certificates: Map<number, Map<string, Held>>
  /** The settled batch's digest, by height (past the base). */
  readonly heads: Map<number, string>
  order: string[]
  readonly cuts: number[]
  settled: Set<string>
  refused: Set<string>
  conflicts: SequenceConflict[]
  waiting: SequenceWait
  active: { readonly binding: SequenceBinding; readonly start: SequenceChain } | null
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
    for (const [height, held] of old?.certificates ?? []) if (height > base.chain.height) e.certificates.set(height, held)
    e.unjudged = old?.unjudged ?? []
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

  /** Whether certificates wait here for a binding that certifies them. */
  holdsUnjudged(domain: string): boolean { return (this.#domains.get(domain)?.unjudged.length ?? 0) > 0 }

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

  /** How far the certificates held reach over the settled chain without a gap, whether or not they can settle yet. */
  reach(domain: string): { readonly height: number; readonly head: string } {
    const e = this.#entry(domain)
    let { height, head } = e.chain
    for (;;) {
      const next = [...e.certificates.get(height + 1)?.values() ?? []].find(h => h.certificate.batch.prev === head)
      if (next === undefined) return { height, head }
      height++
      head = next.digest
    }
  }

  /**
   * The certificates a replica whose chain reaches `from` lacks, by height: those above it, another
   * batch than its own at its height, and every pair that contradicts (evidence it may not have).
   */
  after(domain: string, from: { readonly height: number; readonly head: string }): readonly { readonly digest: string; readonly certificate: SequenceCertificate }[] {
    const e = this.#domains.get(domain)
    if (e === undefined) return []
    const out = new Map<string, SequenceCertificate>()
    for (const { a, b } of e.conflicts) for (const c of [a, b]) out.set(sequenceBatchDigest(c.logId, c.domain, c.batch), c)
    for (const [height, held] of e.certificates) for (const [digest, h] of held) {
      if (height > from.height || held.size > 1 || (height === from.height && digest !== from.head)) out.set(digest, h.certificate)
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
    if (c.batch.height <= e.base.chain.height || e.certificates.get(c.batch.height)?.has(digest) === true) return 'known'
    const by: string[] = []
    for (const b of bindings) if (await this.#certifies(c, b)) by.push(sequenceBindingRef(b))
    if (by.length > 0) {
      const now = this.#entry(c.domain)
      const before = now.conflicts.length
      this.#hold(c.domain, now, { certificate: c, digest, by })
      return now.conflicts.length > before ? 'conflict' : 'added'
    }
    // Made before a recovery known here, under a number no binding has: nothing will ever certify it
    if (bindings.some(b => b.recovery > c.batch.recovery) && !bindings.some(b => b.recovery === c.batch.recovery)) return 'invalid'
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
    if (e === undefined || e.unjudged.length === 0) return []
    const waiting = e.unjudged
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
    e.record = null
    if (other !== undefined) this.#conflict(domain, e, height, other.certificate, h.certificate, other.by.filter(ref => h.by.includes(ref)))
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

  /** Which binding judges the height after the chain's, in force from where; null while its start is not reached. */
  #activate(domain: string, e: Entry, input: SequenceInput): SequenceWait | null {
    const known = input.segment.bindings.filter((b, i) => i === 0 || b.from - 1 <= input.ceiling)
    let next: SequenceBinding | null = null
    for (let i = known.length - 1; i >= 0; i--) {
      const b = known[i]!
      const start = b.policy.start
      if (start !== undefined) {
        // In force already, or its position is this one: a chain that went past it, or reached it over
        // another batch, contradicts what governance named
        const ref = sequenceBindingRef(b)
        if (e.active === null ? e.base.bindingRef === ref : sequenceBindingRef(e.active.binding) === ref) { next = b; break }
        const at = start.height === e.chain.height ? e.chain.head : e.heads.get(start.height) ?? (start.height === e.base.chain.height ? e.base.chain.head : undefined)
        if (start.height > e.chain.height) continue
        if (at !== start.head || start.height < e.chain.height) return { kind: 'start', height: start.height }
        next = b
        break
      }
      if (i === 0 || b.from - 1 <= e.chain.authorityMs) { next = b; break }
    }
    if (next === null) return { kind: 'certificate' }
    if (e.active === null || sequenceBindingRef(e.active.binding) !== sequenceBindingRef(next)) {
      e.active = { binding: next, start: e.chain }
      e.record = null
    } else if (e.active.binding !== next) e.active = { ...e.active, binding: next }
    return null
  }

  /**
   * The batches between the chain and the position governance named last (`SequencePolicy.start`), by
   * height: a replica that comes after a conflict follows these through it. Null while the
   * certificates held do not lead from the chain to that position.
   */
  #named(e: Entry, input: SequenceInput): ReadonlyMap<number, string> | null {
    const start = input.segment.bindings.filter((b, i) => (i === 0 || b.from - 1 <= input.ceiling) && b.policy.start !== undefined).at(-1)?.policy.start
    if (start === undefined || start.height <= e.chain.height) return null
    const path = new Map<number, string>()
    let digest = start.head
    for (let height = start.height; height > e.chain.height; height--) {
      const held = e.certificates.get(height)?.get(digest)
      if (held === undefined) return null
      path.set(height, digest)
      digest = held.certificate.batch.prev
    }
    return digest === e.chain.head ? path : null
  }

  /** Settle every batch that can settle now; returns the domain's record. */
  evaluate(domain: string, input: SequenceInput): SequenceRecord {
    const e = this.#entry(domain)
    const aliases = new Map<string, VerifierHeldFact>()
    for (const f of input.held) { aliases.set(f.id, f); for (const a of f.aliases) aliases.set(a, f) }
    const open = (f: VerifierHeldFact) => !e.settled.has(f.id) && !e.refused.has(f.id) && f.t >= input.segment.from && f.t <= input.segment.until
    const before = e.waiting
    const path = this.#named(e, input)
    for (;;) {
      if (e.ends.has(input.segment.until)) { e.waiting = { kind: 'closed' }; break }
      const waits = this.#activate(domain, e, input)
      if (waits !== null) { e.waiting = waits; break }
      const height = e.chain.height + 1
      const { binding, start } = e.active!
      const ref = sequenceBindingRef(binding)
      const named = path?.get(height)
      // A contradicted height settles nothing more, until governance names the batch to go on from
      if (named === undefined && e.conflicts.some(c => c.height <= height && c.by.includes(ref))) { e.waiting = { kind: 'conflict' }; break }
      // The lane ends with the batch whose authority cut passes its last author time
      if (e.chain.authorityMs >= input.segment.until) {
        for (const f of input.held) if (open(f)) e.refused.add(f.id)
        e.ends.set(input.segment.until, e.order.length)
        // The next segment on this lane starts under its own first binding
        e.active = null
        e.record = null
        continue
      }
      const next = [...e.certificates.get(height)?.values() ?? []].find(h => h.by.includes(ref) && (named === undefined || h.digest === named))
      if (next === undefined) {
        const recovery = Math.max(binding.recovery, ...e.unjudged.map(c => c.batch.recovery))
        e.waiting = recovery > binding.recovery ? { kind: 'recovery', recovery } : { kind: 'certificate' }
        break
      }
      const { batch } = next.certificate
      if (batch.prev !== e.chain.head) {
        // Certified over another history than the settled one: the batch below it is contradicted
        const below = [...e.certificates.get(e.chain.height)?.values() ?? []].find(h => h.digest === e.chain.head)
        if (e.chain.height > start.height) this.#conflict(domain, e, e.chain.height, below?.certificate ?? next.certificate, next.certificate, [ref])
        e.certificates.get(height)!.delete(next.digest)
        continue
      }
      if (batch.authorityMs > input.ceiling) { e.waiting = { kind: 'authority', throughMs: batch.authorityMs }; break }
      const kept = e.restored.get(height)
      if (kept !== undefined && kept.head === next.digest && kept.bindingRef === ref && kept.order.every(id => aliases.has(id) && open(aliases.get(id)!))) {
        this.#apply(domain, e, binding, { height, head: next.digest, atMs: kept.atMs, authorityMs: kept.authorityMs, floorMs: kept.floorMs, stateKey: kept.stateKey }, kept.order, [], true)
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
        e.certificates.get(height)!.delete(next.digest)
        continue
      }
      this.#apply(domain, e, binding, decision.chain, decision.order, decision.refused, false)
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
      for (const f of input.held) if (open(f)) { e.refused.add(f.id); e.record = null }
    }
    if (e.record === null || JSON.stringify(before) !== JSON.stringify(e.waiting)) {
      e.record = { chain: e.chain, order: e.order.slice(), cuts: e.cuts.slice(), refused: new Set(e.refused), waiting: e.waiting, conflicts: e.conflicts, active: e.active?.binding ?? null, ends: new Map(e.ends) }
    }
    return e.record
  }

  /** The batch settled at the chain's height; undefined before the first, or where its certificate is not held (a checkpoint's position). */
  lastBatch(domain: string): SequenceBatch | undefined {
    const { chain, certificates } = this.#entry(domain)
    return certificates.get(chain.height)?.get(chain.head)?.certificate.batch
  }

  /** The start and binding in force at the settled height (what a checkpoint records). */
  position(domain: string): { readonly chain: SequenceChain; readonly bindingRef: string | null } {
    const e = this.#entry(domain)
    return { chain: e.chain, bindingRef: e.active === null ? null : sequenceBindingRef(e.active.binding) }
  }

  #apply(domain: string, e: Entry, binding: SequenceBinding, chain: SequenceChain, order: readonly string[], refused: readonly string[], restored: boolean): void {
    e.chain = chain
    e.heads.set(chain.height, chain.head)
    for (const id of order) { e.order.push(id); e.cuts.push(chain.authorityMs); e.settled.add(id) }
    for (const id of refused) e.refused.add(id)
    e.record = null
    e.restored.delete(chain.height)
    perfCount('finality.sequence.batches')
    if (!restored) this.#options.onSettled?.(domain, { ...chain, bindingRef: sequenceBindingRef(binding), order: [...order] })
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
      context: encodeSequenceContext(this.#options.logId, domain, b.policy, b.recovery, b.from, start), ceiling, held, proposal: proposal.map(f => f.id).sort(), ...(check ? { check: true } : {}),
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
  readonly epoch: number
  /** The recovery the caller knows of (`SequenceBinding.recovery`): a header after a later one is an error of its own (`SEQUENCE_RECOVERY_UNKNOWN`). */
  readonly recovery: number
  readonly header: SequenceHeader
  readonly proof: Uint8Array
}

/**
 * Whether `proof` certifies `header` under a binding, by the pinned verifier, from these bytes alone:
 * neither the batch's ids nor the chain below it are needed. `digest` is the batch's (the `prev` of
 * the next one). That the binding is the one in force at that height is the caller's to know.
 */
export async function checkSequenceHeader(check: HeaderCheck, program: SequenceProgram = SEQUENCE_PROGRAM): Promise<{ readonly valid: boolean; readonly digest: string }> {
  const { logId, domain, policy, epoch, recovery, header, proof } = check
  const problem = sequencePolicyProblem(policy) ?? sequenceHeaderProblem(header) ?? (proof.length + 256 > MAX_CERTIFICATE_BYTES ? 'proof' : null)
  if (problem !== null) throw new Error(`SEQUENCE_HEADER_INVALID: ${problem}`)
  if (header.recovery > recovery) throw new Error(`SEQUENCE_RECOVERY_UNKNOWN: the header names recovery ${header.recovery}, and ${recovery} is the last one known here`)
  const compiled = await prepareProgram(program, undefined)
  const input = encodeVerifierCall({
    state: new Uint8Array(), evidence: encodeHeaderEvidence(header, proof), decide: true, check: true,
    context: encodeSequenceContext(logId, domain, policy, recovery, epoch, sequenceGenesis(logId, domain)), ceiling: Number.POSITIVE_INFINITY, held: [], proposal: [],
  })
  const out = callPinnedWasm(compiled, 'verify_finality', input, { kind: 'verifier', maxInstructions: verifierFuelBudget(input.length), result: 'bytes', maxOutputBytes: MAX_VERIFIER_OUTPUT_BYTES })
  if (!out.ok) throw new Error(`SEQUENCE_HEADER_UNCHECKED: ${out.reason}`)
  const answer = decodeSequenceOutput(out.result as Uint8Array)
  if (!('valid' in answer)) throw new Error('FINALITY_OUTPUT_INVALID: check')
  return answer
}

function freshEntry(base: SequenceBase): Entry {
  return {
    base, chain: base.chain, certificates: new Map(), heads: new Map(), order: [], cuts: [], settled: new Set(base.settled), refused: new Set(), conflicts: [], waiting: { kind: 'certificate' },
    active: null, unjudged: [], restored: new Map(), lateKey: '', ends: new Map(), record: null,
  }
}
