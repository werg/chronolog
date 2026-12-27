/**
 * The finality verifier runtime (docs/SOVEREIGN_DOMAINS.md §3, §7, §9).
 *
 * A domain's finality is decided by the verifier program its binding names, per binding segment
 * (a change of its order starts a new segment once the authority domain is final behind
 * it). The runtime keeps, per domain and segment, the verifier's state (CAS-rooted: its root is
 * the content address of its canonical bytes) and the decision record: the cut, the decided ids,
 * the binding's ref and the state root. Every finality answer (`factStatus`, `whenFinal`,
 * `queryFinal`, `op.finalized()`, `LogEvent.final`, read evidence) reads that record.
 *
 * ## Calls
 * `verifyFinality(state, evidence, proposal, held) -> { state', decision }` (`finality-call.ts`).
 * Evidence is fed one item per call; the last call of a batch decides. An evaluation without new
 * evidence (held facts changed) is one call with no evidence. The proposal is the held facts not
 * decided yet; held is every held fact. A fact this device just authored, dated above the
 * record's quiet bound, is not evaluated at all (no vote can list it yet), so a local write
 * costs no call.
 *
 * ## Fast paths
 * The runtime asks the kernel `JetRegistry` for the program's jet by program hash and
 * `finality-verifier-v1`. A registered, unquarantined jet answers; otherwise the pinned program runs
 * in the strict sandbox profile (`pinned-wasm.ts`: no floats, no imports, fuel and memory bounds).
 * The program's bytes load and its module compiles (`WebAssembly.compile`, once per process) as
 * soon as a domain binds it. Until it is ready a jet answers alone; without a jet the evaluation
 * waits for it (`onProgramReady`), never a write or a read.
 * The registry's deterministic audit sampling runs the program beside the jet and quarantines a jet
 * whose answer differs (state bytes or decision), taking the program's answer.
 *
 * ## The guard
 * A decision is applied only if the cut is monotone and within the ceiling, no decided fact
 * changes, it names only held facts at or before the ceiling (the authority domain's final cut
 * and the segment's end), and the call stayed within its fuel and evidence caps.
 * Otherwise the call is dropped (state and record unchanged) and reported as
 * `FINALITY_VERIFIER_VIOLATION`. A program out of fuel, trapping or answering malformed bytes
 * decides nothing for that item.
 */
import { bytesToHex, perfCount, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { getDefaultJetRegistry, JetRegistry, ZERO_USAGE, type ChronologJet, type ExecutionProfileId, type JetOutcome } from '@chronolog/kernel'
import { cachedPinnedWasm, callPinnedWasm, compilePinnedWasmAsync, type PinnedWasm } from '@chronolog/materializer/pinned-wasm'
import { decodeVerifierOutput, encodeVerifierCall, encodeVerifierOutput, type VerifierDecision, type VerifierHeldFact } from './finality-call.js'
import { programRef } from './program-bodies.js'

export const FINALITY_PROFILE: ExecutionProfileId = 'finality-verifier-v1'
/** The most bytes one evidence item may carry (a vote that lists the most it may fits). */
export const MAX_EVIDENCE_BYTES = 192 * 1024
/** A verifier program's linear memory cap. */
export const VERIFIER_MEMORY_BYTES = 64 * 1024 * 1024
/** The longest output a verifier may answer. */
export const MAX_VERIFIER_OUTPUT_BYTES = 32 * 1024 * 1024

/** The instruction budget of one call with `inputBytes` of input (deterministic: every replica grants the same). */
export function verifierFuelBudget(inputBytes: number): number {
  return 50_000_000 + 4_000 * inputBytes
}

/** A verifier program the runtime can run: its identity, its codec, and where its bytes come from. */
export interface VerifierProgram<S = unknown, E = unknown, C = unknown> {
  readonly name: string
  /** Its CAS ref (`programRef` of the wasm bytes). */
  readonly ref: string
  newState(): S
  encodeState(state: S): Uint8Array
  decodeState(bytes: Uint8Array): S
  encodeEvidence(evidence: E): Uint8Array
  encodeContext(context: C): Uint8Array
  /** The wasm bytes, for the sandbox (loaded lazily, once per process). */
  load(): Promise<Uint8Array>
}

/** What a verifier jet is invoked with: the call, with the state and evidence as objects. */
export interface VerifierJetCall<S = unknown, E = unknown, C = unknown> {
  readonly state: S
  readonly evidence: E | null
  readonly decide: boolean
  readonly context: C
  readonly ceiling: number
  readonly held: readonly VerifierHeldFact[]
  readonly proposal: readonly string[]
}

/** What a verifier jet answers. It may change `state` in place: `undo` reverts that. */
export interface VerifierJetResult<S = unknown> {
  readonly state: S
  readonly decision: VerifierDecision | null
  readonly undo: (() => void) | null
  /** Instructions the canonical program would have used, when the jet knows (checked against the budget). */
  readonly instructions?: number
}

export type VerifierJet<S = unknown, E = unknown, C = unknown> = ChronologJet<VerifierJetCall<S, E, C>, undefined, VerifierJetResult<S>>

/** The program hash a program's jets are registered under (the hex of its ref). */
export function programHashOf(ref: string): string {
  return ref.replace(/^cas:sha256-/u, '')
}

/** Wrap `invoke` as a `JetOutcome` jet for `program` (abi `host-js`, profile `finality-verifier-v1`). */
export function verifierJet<S, E, C>(program: VerifierProgram<S, E, C>, jetId: string, invoke: (call: VerifierJetCall<S, E, C>) => VerifierJetResult<S>): VerifierJet<S, E, C> {
  return {
    jetId,
    version: '1',
    programHash: programHashOf(program.ref),
    profileId: FINALITY_PROFILE,
    invoke: (call): JetOutcome<VerifierJetResult<S>> => ({ value: invoke(call), usage: ZERO_USAGE, maxCallDepth: 0 }),
  }
}

export type FinalityViolationRule = 'cut-monotone' | 'cut-ceiling' | 'past-ceiling' | 'decided-changed' | 'not-held' | 'fuel' | 'evidence-size' | 'malformed'
/** What the `settled-sequence` guard refuses beyond them (`sequenceViolation`). */
export type SequenceViolationRule = 'height' | 'chain' | 'order' | 'decided-changed' | 'not-held'

export interface FinalityVerifierReport {
  /**
   * `FINALITY_PROGRAM_UNAVAILABLE`: the program's bytes could not be had or do not hash to its ref
   * (rule `load`); the segment decides nothing until they can, and nothing else waits on it.
   */
  readonly code: 'FINALITY_VERIFIER_VIOLATION' | 'FINALITY_VERIFIER_NO_DECISION' | 'FINALITY_PROGRAM_UNAVAILABLE'
  readonly domain: string
  /** The binding segment's start. */
  readonly from: number
  readonly program: string
  /** For a violation: the guard rule it broke; for no decision: `fuel`, `trap`, `output`; `load` for an unavailable program. */
  readonly rule: FinalityViolationRule | SequenceViolationRule | 'trap' | 'output' | 'load'
  readonly detail: string
}

/** One binding segment of a domain's decision record. */
export interface FinalitySegmentRecord {
  readonly from: number
  /** Last author time this segment judges (the next segment's `from` - 1, or +Infinity). */
  readonly until: number
  readonly bindingRef: string
  readonly program: string
  readonly finalThroughMs: number | null
  readonly accepted: ReadonlySet<string>
  readonly refused: ReadonlySet<string>
}

/** A domain's decision record: per segment, and composed (cut, decisions, waiting-on). */
export interface DomainDecisionRecord {
  readonly domain: string
  readonly segments: readonly FinalitySegmentRecord[]
  readonly decisions: ReadonlyMap<string, 'accepted' | 'refused'>
  readonly finalThroughMs: number | null
  readonly waitingOn: readonly PrincipalId[]
}

/** One binding segment as the caller states it, with the verifier context for it. */
export interface BindingSegmentInput<C = unknown> {
  readonly from: number
  /** The canonical binding's ref (`bindingRefOf`). */
  readonly bindingRef: string
  /** Null: a binding with no verifier (`'none'`): nothing is ever final there. */
  readonly program: VerifierProgram<unknown, unknown, C> | null
  /** The context for the segment judging `[from, until]`. */
  readonly context: (range: { readonly from: number; readonly until: number }) => C
  /** Decode the decision extra into signers waited on (the program's own format). */
  readonly waitingOn?: (extra: Uint8Array) => readonly PrincipalId[]
}

export interface EvaluateInput {
  /** Every held fact (beyond a checkpoint's floor). */
  readonly held: readonly VerifierHeldFact[]
  /** Binding segments known (behind the authority domain's final cut), ascending by `from`. */
  readonly bindings: readonly BindingSegmentInput[]
  /** The cut never passes this. */
  readonly ceiling: number
  /** Every evidence item so far, for a segment that starts now. */
  readonly seed: () => Iterable<unknown>
  /** False: decide without applying (`commit` applies the last trial). Default true. */
  readonly commit?: boolean
  /**
   * Held facts decided before the verifier (those the log withdrew): never proposed,
   * so the verifier counts them decided elsewhere (their listings hold nothing).
   */
  readonly excluded?: ReadonlySet<string>
  /**
   * The domain decides the facts its own bindings come from (the authority domain): a segment runs
   * only once the one before it is final up to it, and one that would start behind a cut already
   * reached never starts: its fact came late and is left to the binding in force to refuse.
   */
  readonly ownBindings?: boolean
}

interface StateCell<S> {
  obj: S | null
  bytes: Uint8Array | null
}

interface Instance {
  readonly from: number
  until: number
  readonly bindingRef: string
  readonly program: VerifierProgram | null
  /** What the caller last said of this segment (its context closes over the current authority cut). */
  input: BindingSegmentInput
  state: StateCell<unknown>
  cut: number | null
  readonly accepted: Set<string>
  readonly refused: Set<string>
  quietAboveMs: number
  waitingOn: readonly PrincipalId[]
  pending: unknown[]
  context: Uint8Array | null
  calls: number
  trial: { state: StateCell<unknown>; decision: VerifierDecision; context: Uint8Array } | null
  /** The excluded ids of the last run, sorted and joined. */
  excludedKey: string
  /** `until` at the last run. */
  ranUntil: number
}

interface DomainEntry {
  instances: Instance[]
  /** Held ids the record was evaluated with (and quiet ones since). */
  known: Set<string>
  quiet: Set<string>
  ceiling: number
  record: DomainDecisionRecord
}

export interface FinalityRuntimeOptions {
  /** The registry to ask for jets first (default: the process default; null: no jets at all). */
  readonly jets?: JetRegistry | null
  /**
   * Jets standard programs bring: they answer for a program `jets` has none for, from a registry
   * this runtime owns. They are never registered into `jets`, which other sessions share.
   */
  readonly standardJets?: readonly VerifierJet[]
  /** Program bytes already at hand, by ref (tests, bundles that ship them). */
  readonly programBytes?: ReadonlyMap<string, Uint8Array>
  /** A program the sandbox needed has loaded: decide `domain` again. */
  readonly onProgramReady?: (domain: string) => void
  readonly onReport?: (report: FinalityVerifierReport) => void
  readonly fuelBudget?: (inputBytes: number) => number
}

/** The profile every verifier program compiles and runs under. */
export const PINNED_OPTIONS = { memoryMaxBytes: VERIFIER_MEMORY_BYTES, exports: ['verify_finality'], forbidFloats: true } as const
/** Per program ref: its bytes loading and its module compiling (once per process). */
const PREPARING = new Map<string, Promise<PinnedWasm>>()

/** Load and compile `program`, once per process; a failed load may be retried. */
export function prepareProgram(program: Pick<VerifierProgram, 'name' | 'ref' | 'load'>, bytes: Uint8Array | undefined): Promise<PinnedWasm> {
  let pending = PREPARING.get(program.ref)
  if (pending === undefined) {
    pending = (async () => {
      const b = bytes ?? await program.load()
      if (programRef(b) !== program.ref) throw new Error(`FINALITY_PROGRAM_MISMATCH: ${program.name}`)
      return compilePinnedWasmAsync(program.ref, b, PINNED_OPTIONS)
    })()
    PREPARING.set(program.ref, pending)
    // A failed load may be retried by a later evaluation
    pending.catch(() => PREPARING.delete(program.ref))
  }
  return pending
}

/** Resolves once every verifier program being loaded or compiled in this process is ready (or failed). */
export async function verifierProgramsSettled(): Promise<void> {
  await Promise.allSettled([...PREPARING.values()])
}
const MAX_REPORTS = 64

const emptyRecord = (domain: string): DomainDecisionRecord => ({ domain, segments: [], decisions: new Map(), finalThroughMs: null, waitingOn: [] })

/**
 * The verifier runtime of one session: per domain, the verifier instances of its binding
 * segments and the decision record they make.
 */
export class FinalityRuntime {
  readonly #domains = new Map<string, DomainEntry>()
  readonly #jets: JetRegistry | null
  /** This runtime's own registry of the standard jets (null: `jets: null`, or none given). */
  readonly #standard: JetRegistry | null
  readonly #options: FinalityRuntimeOptions
  readonly #reports: FinalityVerifierReport[] = []
  /** Domains waiting on a program's compile, notified once when it is ready. */
  readonly #waiting = new Set<string>()

  constructor(options: FinalityRuntimeOptions = {}) {
    this.#options = options
    this.#jets = options.jets === undefined ? getDefaultJetRegistry() : options.jets
    // Seeded here, once: what a shared registry lists never depends on whether this session decided.
    // It audits at the configured registry's rate and reports divergences to its hook, as the
    // standard jets did when they were registered there.
    const configured = this.#jets
    const standardJets = options.jets === null ? [] : options.standardJets ?? []
    const owned = standardJets.length === 0 ? null : new JetRegistry({
      auditSampleRate: configured?.auditSampleRate ?? 0,
      ...(configured === null ? {} : { onDivergence: record => configured.notifyDivergence(record) }),
    })
    // The first jet given for a program and profile is the one kept
    for (const jet of standardJets) if (!owned!.list().some(j => j.programHash === jet.programHash && j.profileId === jet.profileId)) owned!.register(jet)
    this.#standard = owned
  }

  /** The registry asked first (null: none configured; the standard jets may still answer). */
  get jets(): JetRegistry | null { return this.#jets }

  /** This runtime's own registry of the standard jets: their hits, audits and divergences. */
  get standardJets(): JetRegistry | null { return this.#standard }

  /** Reports of dropped and undecided calls, oldest first (bounded). */
  reports(): readonly FinalityVerifierReport[] { return this.#reports.slice() }

  #report(r: FinalityVerifierReport): void {
    this.#reports.push(r)
    if (this.#reports.length > MAX_REPORTS) this.#reports.shift()
    if (r.code === 'FINALITY_VERIFIER_VIOLATION') perfCount('finality.violations')
    try { this.#options.onReport?.(r) } catch { /* A listener's failure is its own */ }
  }

  #entry(domain: string): DomainEntry {
    let e = this.#domains.get(domain)
    if (e === undefined) this.#domains.set(domain, e = { instances: [], known: new Set(), quiet: new Set(), ceiling: Number.NEGATIVE_INFINITY, record: emptyRecord(domain) })
    return e
  }

  /** Drop `domain`'s verifier states and record: its next evaluation seeds them again (its chains started again). */
  forget(domain: string): void {
    this.#domains.delete(domain)
  }

  /** The domain's decision record. */
  record(domain: string): DomainDecisionRecord {
    return this.#domains.get(domain)?.record ?? emptyRecord(domain)
  }

  /** Queue one evidence item for every segment of `domain` (absorbed at the next evaluation). */
  evidence(domain: string, item: unknown): void {
    const e = this.#entry(domain)
    for (const inst of e.instances) if (inst.program !== null) inst.pending.push(item)
  }

  /**
   * A fact this device just authored in `domain` at `t`. Dated above every segment's quiet bound,
   * it changes no decision: the next evaluation skips it.
   */
  noteAuthored(domain: string, factId: string, t: number): void {
    const e = this.#domains.get(domain)
    if (e === undefined) return
    const last = e.instances.at(-1)
    if (last !== undefined && t >= last.from && e.instances.every(i => t > i.quietAboveMs)) e.quiet.add(factId)
  }

  /** The canonical bytes and the CAS root of a segment's verifier state. */
  verifierState(domain: string, index: number): { readonly bytes: Uint8Array; readonly root: string } | null {
    const inst = this.#domains.get(domain)?.instances[index]
    if (inst === undefined || inst.program === null) return null
    const bytes = stateBytes(inst.program, inst.state)
    return { bytes, root: programRef(bytes) }
  }

  /** Decide `domain` again if its evidence, held facts or context changed; returns its record. */
  evaluate(domain: string, input: EvaluateInput): DomainDecisionRecord {
    const e = this.#entry(domain)
    const commit = input.commit !== false
    this.#syncInstances(e, input)
    const heldIds = new Set(input.held.map(f => f.id))
    let fresh = false
    for (const id of heldIds) if (!e.known.has(id) && !e.quiet.has(id)) { fresh = true; break }
    const ceilingMoved = input.ceiling !== e.ceiling
    const excluded = input.excluded ?? EMPTY_SET
    const excludedKey = [...excluded].sort().join(',')
    for (const [i, inst] of e.instances.entries()) {
      if (input.ownBindings === true && i > 0) {
        const before = e.instances[i - 1]!
        const cut = commit ? before.cut : before.trial?.decision.finalThroughMs ?? before.cut
        if (cut === null || cut < inst.from - 1) {
          for (const later of e.instances.slice(i)) later.trial = null
          break
        }
      }
      if (inst.program === null) continue
      const range = { from: inst.from, until: inst.until }
      const ceiling = Math.min(input.ceiling, inst.until)
      const contextObj = inst.input.context(range)
      const context = inst.program.encodeContext(contextObj)
      // A trial left behind (its evidence absorbed) is decided again when committing
      const changed = ceilingMoved || fresh || inst.context === null || !equalBytes(context, inst.context) ||
        excludedKey !== inst.excludedKey || inst.until !== inst.ranUntil || (commit && inst.trial !== null)
      if (inst.pending.length === 0 && !changed) continue
      const held = input.held.filter(f => f.t >= inst.from && f.t <= inst.until)
      inst.excludedKey = excludedKey
      inst.ranUntil = inst.until
      this.#run(domain, inst, { context, contextObj, ceiling, held, commit, excluded })
    }
    if (commit) {
      e.known = heldIds
      e.quiet.clear()
      e.ceiling = input.ceiling
      this.#compose(domain, e)
      return e.record
    }
    return this.#compose(domain, e, true)
  }

  /** Apply the decisions the last `evaluate(..., { commit: false })` made. */
  commit(domain: string, input: Pick<EvaluateInput, 'held' | 'ceiling'>): DomainDecisionRecord {
    const e = this.#entry(domain)
    for (const inst of e.instances) {
      if (inst.trial === null) continue
      this.#apply(inst, inst.trial.state, inst.trial.decision)
      inst.context = inst.trial.context
      inst.trial = null
    }
    e.known = new Set(input.held.map(f => f.id))
    e.quiet.clear()
    e.ceiling = input.ceiling
    this.#compose(domain, e)
    return e.record
  }

  /** `bindings` without those that would start at or before a cut the one in force already reached. */
  #startable(e: DomainEntry, bindings: readonly BindingSegmentInput[]): readonly BindingSegmentInput[] {
    const out: BindingSegmentInput[] = []
    for (const b of bindings) {
      const last = out.at(-1)
      const from = out.length === 1 ? Number.NEGATIVE_INFINITY : last?.from
      const cut = last === undefined ? null : e.instances.find(inst => inst.from === from && inst.bindingRef === last.bindingRef)?.cut ?? null
      if (cut === null || cut < b.from) out.push(b)
    }
    return out
  }

  #syncInstances(e: DomainEntry, input: EvaluateInput): void {
    const next: Instance[] = []
    const bindings = input.ownBindings === true ? this.#startable(e, input.bindings) : input.bindings
    bindings.forEach((b, i) => {
      const from = i === 0 ? Number.NEGATIVE_INFINITY : b.from
      const until = i + 1 < bindings.length ? bindings[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
      const kept = e.instances.find(inst => inst.from === from && inst.bindingRef === b.bindingRef)
      if (kept !== undefined) { kept.until = until; kept.input = b; next.push(kept); return }
      const program = b.program
      const inst: Instance = {
        from, until, bindingRef: b.bindingRef, program, input: b,
        state: { obj: program === null ? null : program.newState(), bytes: null },
        cut: null, accepted: new Set(), refused: new Set(), quietAboveMs: Number.NEGATIVE_INFINITY, waitingOn: [],
        pending: program === null ? [] : [...input.seed()], context: null, calls: 0, trial: null, excludedKey: '', ranUntil: until,
      }
      // Compile eagerly when no jet handles this program or audit sampling needs the Wasm oracle;
      // otherwise a registered, unquarantined jet answers with zero Wasm fetch/compile overhead.
      if (program !== null) {
        const hash = programHashOf(program.ref)
        const configuredJet = this.#jets?.resolve(hash, { profileId: FINALITY_PROFILE }) ?? null
        const activeRegistry = configuredJet !== null ? this.#jets : this.#standard
        const hasJet = configuredJet !== null || (this.#standard?.resolve(hash, { profileId: FINALITY_PROFILE }) ?? null) !== null
        if (!hasJet || (activeRegistry?.auditSampleRate ?? 0) > 0) {
          void prepareProgram(program, this.#options.programBytes?.get(program.ref)).catch(() => undefined)
        }
      }
      next.push(inst)
    })
    e.instances = next
  }

  #run(domain: string, inst: Instance, call: { readonly context: Uint8Array; readonly contextObj: unknown; readonly ceiling: number; readonly held: readonly VerifierHeldFact[]; readonly commit: boolean; readonly excluded: ReadonlySet<string> }): void {
    const proposal = call.held.filter(f => !inst.accepted.has(f.id) && !inst.refused.has(f.id) && !call.excluded.has(f.id)).map(f => f.id).sort()
    if (call.commit) inst.trial = null
    const items = inst.pending
    // A trial absorbs its evidence for good, then decides without evidence; a committing batch decides on its last item
    const steps: { evidence: unknown; decide: boolean }[] = call.commit
      ? (items.length === 0 ? [{ evidence: null, decide: true }] : items.map((ev, i) => ({ evidence: ev, decide: i === items.length - 1 })))
      : [...items.map(ev => ({ evidence: ev, decide: false })), { evidence: null, decide: true }]
    let consumed = 0
    for (const step of steps) {
      const outcome = this.#call(domain, inst, { ...call, proposal, evidence: step.evidence, decide: step.decide })
      // The program is not compiled yet: evaluate again once it is (`onProgramReady`)
      if (outcome === 'blocked') { inst.context = null; break }
      if (step.evidence !== null) consumed++
      if (outcome === 'dropped') continue
      if (outcome.decision === null) { inst.state = outcome.state; continue }
      if (call.commit) {
        this.#apply(inst, outcome.state, outcome.decision)
        inst.context = call.context
      } else {
        inst.trial = { state: outcome.state, decision: outcome.decision, context: call.context }
      }
    }
    inst.pending = items.slice(consumed)
  }

  /**
   * One verifier call, guarded: the new state and decision, 'dropped' (violation or no decision:
   * the state stays), or 'blocked' (the program's bytes are not loaded yet, or the host refused
   * memory: the evidence waits).
   */
  #call(domain: string, inst: Instance, call: {
    readonly context: Uint8Array; readonly contextObj: unknown; readonly ceiling: number; readonly held: readonly VerifierHeldFact[]; readonly proposal: readonly string[]
    readonly evidence: unknown; readonly decide: boolean; readonly commit: boolean
  }): { state: StateCell<unknown>; decision: VerifierDecision } | 'dropped' | 'blocked' | { state: StateCell<unknown>; decision: null } {
    const program = inst.program!
    const report = (code: FinalityVerifierReport['code'], rule: FinalityVerifierReport['rule'], detail: string): 'dropped' => {
      this.#report({ code, domain, from: inst.from, program: program.ref, rule, detail })
      return 'dropped'
    }
    const evidence = call.evidence === null ? null : program.encodeEvidence(call.evidence)
    if (evidence !== null && evidence.length > MAX_EVIDENCE_BYTES) {
      return report('FINALITY_VERIFIER_VIOLATION', 'evidence-size', `${evidence.length} > ${MAX_EVIDENCE_BYTES} bytes`)
    }
    perfCount('finality.verifierCalls')
    if (call.decide) perfCount('finality.evaluations')
    const sampleKey = `${domain}|${inst.from}|${inst.bindingRef}|${inst.calls++}`
    // The configured registry first (its own jet for a program wins), then the standard jets
    const hash = programHashOf(program.ref)
    const fromConfigured = this.#jets?.resolve(hash, { profileId: FINALITY_PROFILE }) as VerifierJet | null | undefined ?? null
    const jets = fromConfigured !== null ? this.#jets : this.#standard
    const jet = fromConfigured ?? (this.#standard?.resolve(hash, { profileId: FINALITY_PROFILE }) as VerifierJet | null | undefined ?? null)
    const encodeInput = (state: Uint8Array) => encodeVerifierCall({ state, evidence, decide: call.decide, context: call.context, ceiling: call.ceiling, held: call.held, proposal: call.proposal })
    let result: { state: StateCell<unknown>; decision: VerifierDecision | null; instructions: number; undo: (() => void) | null }
    if (jet !== null) {
      perfCount('finality.jetHits')
      // An audit needs the compiled program: until it is ready the jet answers alone
      const audit = jets!.shouldAudit(sampleKey) && cachedPinnedWasm(program.ref, PINNED_OPTIONS) !== undefined
      const before = audit ? encodeInput(stateBytes(program, inst.state)) : null
      const obj = inst.state.obj ?? program.decodeState(inst.state.bytes!)
      const out = jet.invoke({ state: obj, evidence: call.evidence, decide: call.decide, context: call.contextObj, ceiling: call.ceiling, held: call.held, proposal: call.proposal }, undefined)
      if (out instanceof Promise) throw new Error('FINALITY_JET_ASYNC: a verifier jet answers synchronously')
      const value = out.value
      result = { state: { obj: value.state, bytes: null }, decision: value.decision, instructions: value.instructions ?? 0, undo: value.undo }
      if (audit) {
        jets!.recordAudit()
        const canonical = this.#sandbox(domain, inst, before!)
        if (canonical !== 'blocked' && canonical !== 'dropped') {
          const jetBytes = encodeVerifierOutput({ state: program.encodeState(value.state), decision: value.decision })
          const wasmBytes = encodeVerifierOutput({ state: canonical.state.bytes!, decision: canonical.decision })
          if (!equalBytes(jetBytes, wasmBytes)) {
            jets!.recordDivergence(jet, `audit: ${domain} ${sampleKey}: jet ${bytesToHex(sha256Sync(jetBytes))} != program ${bytesToHex(sha256Sync(wasmBytes))}`)
            value.undo?.()
            result = { ...canonical, undo: null }
          }
        } else if (canonical === 'dropped') {
          // The program decided nothing (out of fuel, trapped) where the jet answered: the jet is wrong
          jets!.recordDivergence(jet, `audit: ${domain} ${sampleKey}: the program decided nothing`)
          value.undo?.()
          return 'dropped'
        }
      }
    } else {
      const bytesIn = encodeInput(stateBytes(program, inst.state))
      const out = this.#sandbox(domain, inst, bytesIn)
      if (out === 'blocked' || out === 'dropped') return out
      result = { ...out, undo: null }
    }
    const fail = (rule: FinalityViolationRule, detail: string): 'dropped' => {
      result.undo?.()
      return report('FINALITY_VERIFIER_VIOLATION', rule, detail)
    }
    if (result.instructions > this.#budget(inputLength(call, evidence))) return fail('fuel', `${result.instructions} instructions over the budget`)
    const d = result.decision
    if (!call.decide) {
      if (d !== null) return fail('malformed', 'a decision where none was asked')
      return { state: result.state, decision: null }
    }
    if (d === null) return fail('malformed', 'no decision where one was asked')
    // The guard (Principle 5): monotone cut within the ceiling, decided facts unchanged, held facts only
    const prev = inst.cut
    if (prev !== null && (d.finalThroughMs === null || d.finalThroughMs < prev)) return fail('cut-monotone', `cut ${d.finalThroughMs} after ${prev}`)
    if (d.finalThroughMs !== null && d.finalThroughMs > call.ceiling) return fail('cut-ceiling', `cut ${d.finalThroughMs} past the ceiling ${call.ceiling}`)
    const heldIds = new Set(call.held.map(f => f.id))
    const accepted = new Set(d.accepted)
    for (const id of d.accepted) {
      if (!heldIds.has(id)) return fail('not-held', `accepted ${id} is not held`)
      if (inst.refused.has(id)) return fail('decided-changed', `${id} was refused`)
    }
    for (const id of d.refused) {
      if (!heldIds.has(id)) return fail('not-held', `refused ${id} is not held`)
      if (inst.accepted.has(id) || accepted.has(id)) return fail('decided-changed', `${id} was accepted`)
    }
    // A decision past the ceiling could belong to a segment a rotation not final yet starts
    const timeOf = new Map(call.held.map(f => [f.id, f.t]))
    for (const id of [...d.accepted, ...d.refused]) {
      if (timeOf.get(id)! > call.ceiling) return fail('past-ceiling', `${id} at ${timeOf.get(id)} is past the ceiling ${call.ceiling}`)
    }
    if (!call.commit && result.undo !== null) {
      // A trial must not leave its cut in the state a later round starts from: keep its bytes, undo the jet's change
      const state: StateCell<unknown> = { obj: null, bytes: program.encodeState(result.state.obj) }
      result.undo()
      return { state, decision: d }
    }
    return { state: result.state, decision: d }
  }

  #budget(inputBytes: number): number {
    return (this.#options.fuelBudget ?? verifierFuelBudget)(inputBytes)
  }

  /** Run the pinned program on `input`; 'blocked' while its bytes load, 'dropped' when it decides nothing. */
  #sandbox(domain: string, inst: Instance, input: Uint8Array): { state: StateCell<unknown>; decision: VerifierDecision | null; instructions: number } | 'dropped' | 'blocked' {
    const program = inst.program!
    const compiled = this.#compiledFor(domain, inst.from, program)
    if (compiled === null) return 'blocked'
    const out = callPinnedWasm(compiled, 'verify_finality', input, { kind: 'verifier', maxInstructions: this.#budget(input.length), result: 'bytes', maxOutputBytes: MAX_VERIFIER_OUTPUT_BYTES })
    perfCount('finality.fuel', out.instructions)
    if (!out.ok) {
      if (out.reason === 'memory') return 'blocked'
      this.#report({ code: 'FINALITY_VERIFIER_NO_DECISION', domain, from: inst.from, program: program.ref, rule: out.reason, detail: `${out.instructions} instructions` })
      return 'dropped'
    }
    try {
      const decoded = decodeVerifierOutput(out.result as Uint8Array)
      return { state: { obj: null, bytes: decoded.state }, decision: decoded.decision, instructions: out.instructions }
    } catch (err) {
      this.#report({ code: 'FINALITY_VERIFIER_NO_DECISION', domain, from: inst.from, program: program.ref, rule: 'output', detail: err instanceof Error ? err.message : String(err) })
      return 'dropped'
    }
  }

  /**
   * The compiled program, or null while it loads and compiles (started here, once per process:
   * `WebAssembly.compile`, never a synchronous compile a browser's main thread refuses). When it is
   * ready, `onProgramReady(domain)` asks for the domain to be decided again.
   */
  #compiledFor(domain: string, from: number, program: VerifierProgram): PinnedWasm | null {
    const ready = cachedPinnedWasm(program.ref, PINNED_OPTIONS)
    if (ready !== undefined) return ready
    const waiting = `${domain}\u0000${program.ref}`
    if (!this.#waiting.has(waiting)) {
      this.#waiting.add(waiting)
      void prepareProgram(program, this.#options.programBytes?.get(program.ref)).then(
        () => { this.#waiting.delete(waiting); this.#options.onProgramReady?.(domain) },
        (err: unknown) => {
          this.#waiting.delete(waiting)
          this.#report({ code: 'FINALITY_PROGRAM_UNAVAILABLE', domain, from, program: program.ref, rule: 'load', detail: err instanceof Error ? err.message : String(err) })
        },
      )
    }
    return null
  }

  #apply(inst: Instance, state: StateCell<unknown>, d: VerifierDecision): void {
    inst.state = state
    inst.cut = d.finalThroughMs
    for (const id of d.accepted) inst.accepted.add(id)
    for (const id of d.refused) inst.refused.add(id)
    inst.quietAboveMs = d.quietAboveMs
    inst.waitingOn = inst.input.waitingOn?.(d.extra) ?? []
  }

  /** The domain's record from its segments: a later segment's cut counts once every earlier one is final through its end. */
  #compose(domain: string, e: DomainEntry, trial = false): DomainDecisionRecord {
    const view = (inst: Instance) => trial && inst.trial !== null
      ? { cut: inst.trial.decision.finalThroughMs, accepted: new Set([...inst.accepted, ...inst.trial.decision.accepted]), refused: new Set([...inst.refused, ...inst.trial.decision.refused]), waitingOn: inst.input.waitingOn?.(inst.trial.decision.extra) ?? [] }
      : { cut: inst.cut, accepted: inst.accepted, refused: inst.refused, waitingOn: inst.waitingOn }
    const segments: FinalitySegmentRecord[] = []
    const decisions = new Map<string, 'accepted' | 'refused'>()
    let cut: number | null = null
    let waitingOn: readonly PrincipalId[] = []
    let open = true
    e.instances.forEach((inst, i) => {
      const v = view(inst)
      segments.push({ from: inst.from, until: inst.until, bindingRef: inst.bindingRef, program: inst.program?.ref ?? 'none', finalThroughMs: v.cut, accepted: v.accepted, refused: v.refused })
      for (const id of v.accepted) decisions.set(id, 'accepted')
      for (const id of v.refused) decisions.set(id, 'refused')
      if (!open) return
      if (i > 0 && (cut === null || cut < inst.from - 1)) { open = false; return }
      if (v.cut !== null && (cut === null || v.cut > cut)) cut = v.cut
      waitingOn = v.waitingOn
      if (v.cut === null || v.cut < inst.until) open = false
    })
    const record: DomainDecisionRecord = { domain, segments, decisions, finalThroughMs: cut, waitingOn }
    if (!trial) e.record = record
    return record
  }
}

const EMPTY_SET: ReadonlySet<string> = new Set()

function stateBytes(program: VerifierProgram, cell: StateCell<unknown>): Uint8Array {
  if (cell.bytes === null) cell.bytes = program.encodeState(cell.obj)
  return cell.bytes
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

/** The input's size without the state: the budget a jet's reported instructions are held to. */
function inputLength(call: { readonly context: Uint8Array; readonly held: readonly VerifierHeldFact[]; readonly proposal: readonly string[] }, evidence: Uint8Array | null): number {
  let n = 2 + 4 + 4 + (evidence?.length ?? 0) + 4 + call.context.length + 8 + 4 + 4 + 32 * call.proposal.length
  for (const f of call.held) n += 32 + 8 + 4 + 32 * f.aliases.length
  return n
}
