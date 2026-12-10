import { utf8 } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import { FoldInterruptedError, type SignedFact } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { contentResourceHashes, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { deriveKeys, deriveRecord, type DeriveHost, type DeriveKeys, type DeriveRequest, type DeriveRefusal, type DeriveView } from './derive-bridge.js'
import { MACHINE_PROFILE, readMachineDescriptor, type MachineDescriptor } from './machine-derivation.js'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import type { ReducerInvocationInput, ReducerInvocationResult } from './quickjs-sandbox.js'
import { MissingDependencyError } from './sandbox-errors.js'

/**
 * Who a replica believes about derivation outputs.
 *
 * - `execute`: nobody; every derivation runs here (the reference: claims are never needed).
 * - `trust`: an output at least `threshold` of `trustedSigners` claimed for a read set the
 *   descriptor finds valid for this request's context is taken as is, when it is the only one;
 *   otherwise it runs here.
 * - `claims-only`: as `trust`, but it never runs anything: with no such output (or a dispute) the
 *   fold waits (`FoldInterruptedError`, `DERIVATION_AWAITING_ATTESTATION` / `DERIVATION_DISPUTED`)
 *   and tries again as claims arrive. For a replica that cannot run the machine.
 *
 * A run's identity is its derivation and its read set (what it observed of the context, with the
 * values it saw): a claim names both (`context.reads`), so claims made against different contexts
 * are claims about different runs, and a signer equivocates exactly when it claims two outputs for
 * one (derivation, read set). An honest claim gives the output execution would, so replicas with
 * different policies agree on every state; a dishonest one is caught by any replica that executes.
 */
export type DerivePolicy =
  | { readonly mode: 'execute' }
  | { readonly mode: 'trust' | 'claims-only'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }

type ClaimPolicy = Extract<DerivePolicy, { mode: 'trust' | 'claims-only' }>

export interface DerivationClaim {
  readonly signerHex: string
  readonly outputRoot: string
  /** The claimed run's read set (`cas:sha256-`); a claim without one cannot be checked and counts for nothing. */
  readonly readsRoot: string | null
  readonly factId: string
}

/** Eligible claims that disagree: two outputs reached the threshold for runs valid in one context. */
export interface DerivationDispute {
  readonly request: DeriveRequest
  readonly drvHash: string
  readonly outputs: readonly { readonly outputRoot: string; readonly readsRoot: string; readonly signers: readonly string[] }[]
}

/** A claimed answer that running it contradicted (`verifyClaimed`): the evidence for a challenge. */
export interface DerivationOverturn {
  readonly request: DeriveRequest
  readonly drvHash: string
  readonly claimedOutputRoot: string
  readonly executedOutputRoot: string
  readonly claimers: readonly string[]
}

/** How this replica knows an answer: it ran it, or it took a valid eligible claim (provisional until challenge-free). */
export type DerivationBasis = 'executed' | 'claimed'

export interface DerivationAnswer {
  readonly request: DeriveRequest
  readonly keys: DeriveKeys
  readonly output: JsonValue
  /** The output as stored (`cas:sha256-`): what a claim names. */
  readonly outputRoot: string
  /** The run's read set as stored (`cas:sha256-`): the claim's `context.reads`. */
  readonly readsRoot: string
  readonly basis: DerivationBasis
  /** For a claimed answer: the signers whose claim it took. */
  readonly claimers: readonly string[]
  /** The run's read set itself (what `readsRoot` stores). */
  readonly reads: JsonValue
  /** For a descriptor that queries the log: the view it was learned in (`verifyClaimed` runs it there). */
  readonly view?: DeriveView | undefined
}

export interface DerivationTableOptions {
  readonly cas: ContentAddressedStore
  readonly sandbox: { invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> }
  /** Descriptors (`cas:sha256-`) the binding may ask for. */
  readonly allowed: ReadonlySet<string>
  /**
   * Refuse every request with this code, as an error the guest sees (deterministic): for a binding
   * whose derivations cannot run here on any replica, such as one in a private domain, whose outputs
   * would be stored and published in the clear.
   */
  readonly refuse?: string
  readonly policy: DerivePolicy
  /** The claims this replica has seen for a derivation (see `DerivationClaimIndex`). */
  readonly claims?: (drvHash: string) => readonly DerivationClaim[]
  readonly partition?: CasPartition
  readonly logId?: string | null
  /** Called once per answer as it becomes known. */
  readonly onAnswer?: (answer: DerivationAnswer) => void
  /** Called each time an invocation is given an answer. */
  readonly onUse?: (answer: DerivationAnswer) => void
  /** Eligible claims disagreed; the answer was executed instead (the evidence for a challenge). */
  readonly onDispute?: (dispute: DerivationDispute) => void
  /** Signers that claimed two outputs for one run; none of their claims count. */
  readonly onEquivocation?: (signerHex: string, drvHash: string, readsRoot: string) => void
  /** A claimed answer `verifyClaimed` contradicted. */
  readonly onOverturn?: (overturn: DerivationOverturn) => void
  /**
   * Whether a failed run's sandbox code is the run's own deterministic outcome (it then becomes
   * the output, `{ rejected: code }`). Any other failure is a fault of this device and interrupts
   * the fold. Default: every failure is a fault.
   */
  readonly isDeterministicCode?: (code: string) => boolean
}

const CAS_REF = /^cas:sha256-([0-9a-f]{64})$/u
const HOST_SPECIFIER = 'chronolog/machine-host'

/**
 * The host of `chronolog:derive` for a binding: answers requests from what it knows, and learns
 * what it does not (`resolve`) from eligible claims valid for the request's context, or by running
 * the descriptor. Answers are kept per (derivation, context), so a fold that re-runs a reducer, or a
 * later part of the same fact asking the same question, gets the same answer without new work.
 */
export class DerivationTable implements DeriveHost {
  readonly #options: DerivationTableOptions
  readonly #descriptors = new Map<string, MachineDescriptor>()
  readonly #answers = new Map<string, DerivationAnswer>()
  /** For a descriptor that queries the log: the views (by topics) each answer was checked valid in. */
  readonly #validIn = new Map<string, WeakSet<object>>()

  constructor(options: DerivationTableOptions) {
    if (options.policy.mode !== 'execute' && !(Number.isSafeInteger(options.policy.threshold) && options.policy.threshold >= 1)) {
      throw new Error('DERIVE_POLICY_THRESHOLD_INVALID')
    }
    this.#options = options
  }

  #refusal(request: DeriveRequest): DeriveRefusal | null {
    if (this.#options.refuse !== undefined) return { error: this.#options.refuse }
    if (!this.#options.allowed.has(request.fn)) return { error: 'DERIVE_FN_NOT_GRANTED' }
    return null
  }

  #keys(request: DeriveRequest, d: MachineDescriptor): DeriveKeys {
    return deriveKeys(request, { profile: d.profile, maxMemoryBytes: d.maxRamBytes, maxFuel: d.maxFuel })
  }

  /**
   * The output this replica knows for the request. For a descriptor that queries the log, only an
   * answer checked valid in this view: the same request in another view (the log moved on, a fold
   * of another order) is checked again (`resolve`) before it is used.
   */
  answer(request: DeriveRequest, view?: DeriveView): { readonly output: JsonValue } | DeriveRefusal | undefined {
    const refusal = this.#refusal(request)
    if (refusal !== null) return refusal
    const d = this.#descriptors.get(request.fn)
    if (d === undefined) return undefined
    const execKey = this.#keys(request, d).execKey
    const a = this.#answers.get(execKey)
    if (a === undefined) return undefined
    if (d.queriesLog === true && !(view !== undefined && this.#validIn.get(execKey)?.has(view.topics) === true)) return undefined
    this.#options.onUse?.(a)
    return { output: a.output }
  }

  /** What this replica knows of a request: its output, how it knows it, and the claim key. */
  known(request: DeriveRequest): DerivationAnswer | undefined {
    const d = this.#descriptors.get(request.fn)
    return d === undefined ? undefined : this.#answers.get(this.#keys(request, d).execKey)
  }

  /** The derivation record a claim for `request` names (its hash is the claim's `derivationHash`). */
  async record(request: DeriveRequest): Promise<ReturnType<typeof deriveRecord>> {
    const d = await this.#descriptor(request.fn)
    return deriveRecord(request, { profile: d.profile, maxMemoryBytes: d.maxRamBytes, maxFuel: d.maxFuel })
  }

  async #descriptor(fn: string): Promise<MachineDescriptor> {
    let d = this.#descriptors.get(fn)
    if (d === undefined) {
      d = await readMachineDescriptor(this.#options.cas, fn)
      if (d.profile !== MACHINE_PROFILE) throw new Error(`DERIVE_PROFILE_UNSUPPORTED:${String(d.profile)}`)
      this.#descriptors.set(fn, d)
    }
    return d
  }

  async resolve(request: DeriveRequest, view?: DeriveView): Promise<void> {
    if (this.#refusal(request) !== null) return
    const d = await this.#descriptor(request.fn)
    const keys = this.#keys(request, d)
    const known = this.#answers.get(keys.execKey)
    if (known !== undefined) {
      if (d.queriesLog !== true) return
      if (view === undefined) throw new Error('DERIVE_VIEW_REQUIRED')
      if (this.#validIn.get(keys.execKey)?.has(view.topics) === true) return
      if (await this.#valid(d, request, known.reads, view)) {
        this.#validIn.get(keys.execKey)!.add(view.topics)
        return
      }
      // What it queried answers differently here: it is another run
      this.#answers.delete(keys.execKey)
      this.#validIn.delete(keys.execKey)
    }
    const policy = this.#options.policy
    if (policy.mode !== 'execute') {
      const taken = await this.#fromClaims(d, request, keys, policy, view)
      if (taken !== null && taken !== 'disputed') {
        this.#learn(taken, view)
        return
      }
      if (policy.mode === 'claims-only') {
        throw new FoldInterruptedError({
          reason: 'host-fault',
          detail: `${taken === 'disputed' ? 'DERIVATION_DISPUTED' : 'DERIVATION_AWAITING_ATTESTATION'}:${keys.drvHash}`,
        })
      }
    }
    this.#learn(await this.#executed(d, request, keys, view), view)
  }

  async #executed(d: MachineDescriptor, request: DeriveRequest, keys: DeriveKeys, view: DeriveView | undefined): Promise<DerivationAnswer> {
    const run = await this.#execute(d, request, view)
    const partition = this.#options.partition ?? 'public'
    // Each node links the content it names (machine checkpoints, drive pages): a claim declares the
    // two roots, so whoever settles it holds, and every replica can fetch, all that its output names
    const store = (v: JsonValue) => this.#options.cas.put(utf8(canonicalJson(v)), contentResourceHashes([v]), partition)
    const outputRoot = `cas:sha256-${await store(run.output)}`
    const readsRoot = `cas:sha256-${await store(run.reads)}`
    return { request, keys, output: run.output, outputRoot, readsRoot, basis: 'executed', claimers: [], reads: run.reads, ...(d.queriesLog === true ? { view } : {}) }
  }

  /** Whether this replica runs derivations (every policy but `claims-only`). */
  get executes(): boolean {
    return this.#options.policy.mode !== 'claims-only'
  }

  /** Whether this replica holds answers it took from claims and has not run itself. */
  get hasClaimed(): boolean {
    for (const a of this.#answers.values()) if (a.basis === 'claimed') return true
    return false
  }

  /**
   * Run every answer this replica took from claims. One that matches becomes executed; one that
   * does not is replaced by what running it gave, and reported (`onOverturn`): a fold that used it
   * must fold again. Before anything leaves the replica on the strength of a claimed answer (an
   * effect, a published checkpoint), it is run here.
   */
  async verifyClaimed(): Promise<{ readonly verified: number; readonly overturned: readonly DerivationOverturn[] }> {
    let verified = 0
    const overturned: DerivationOverturn[] = []
    for (const a of [...this.#answers.values()]) {
      if (a.basis !== 'claimed') continue
      const d = await this.#descriptor(a.request.fn)
      const executed = await this.#executed(d, a.request, a.keys, a.view)
      this.#answers.set(a.keys.execKey, executed)
      this.#options.onAnswer?.(executed)
      if (executed.outputRoot === a.outputRoot) {
        verified++
        continue
      }
      const o: DerivationOverturn = { request: a.request, drvHash: a.keys.drvHash, claimedOutputRoot: a.outputRoot, executedOutputRoot: executed.outputRoot, claimers: a.claimers }
      overturned.push(o)
      this.#options.onOverturn?.(o)
    }
    return { verified, overturned }
  }

  /**
   * The output eligible claims agree on for this context, or null (none reached the threshold, or
   * two did: a dispute, which is reported and executed instead of tie-broken).
   */
  async #fromClaims(d: MachineDescriptor, request: DeriveRequest, keys: DeriveKeys, policy: ClaimPolicy, view: DeriveView | undefined): Promise<DerivationAnswer | 'disputed' | null> {
    // A replica that cannot run it must have what the claims name; one that can runs instead
    const strict = policy.mode === 'claims-only'
    // (read set, output) -> signers, from trusted signers that do not equivocate
    const bySigner = new Map<string, Map<string, Set<string>>>() // signer -> readsRoot -> outputs
    for (const c of this.#options.claims?.(keys.drvHash) ?? []) {
      if (!policy.trustedSigners.has(c.signerHex) || c.readsRoot === null) continue
      let runs = bySigner.get(c.signerHex)
      if (runs === undefined) bySigner.set(c.signerHex, runs = new Map<string, Set<string>>())
      let outs = runs.get(c.readsRoot)
      if (outs === undefined) runs.set(c.readsRoot, outs = new Set())
      outs.add(c.outputRoot)
    }
    const byRun = new Map<string, Map<string, Set<string>>>() // readsRoot -> outputRoot -> signers
    for (const [signer, runs] of bySigner) {
      for (const [readsRoot, outs] of runs) {
        if (outs.size > 1) {
          this.#options.onEquivocation?.(signer, keys.drvHash, readsRoot)
          continue
        }
        let byOut = byRun.get(readsRoot)
        if (byOut === undefined) byRun.set(readsRoot, byOut = new Map<string, Set<string>>())
        const out = [...outs][0]!
        let signers = byOut.get(out)
        if (signers === undefined) byOut.set(out, signers = new Set())
        signers.add(signer)
      }
    }
    // Every read set valid for this context, each checked once
    const qualifying: { outputRoot: string; readsRoot: string; reads: JsonValue; signers: string[] }[] = []
    for (const readsRoot of [...byRun.keys()].sort()) {
      const byOut = byRun.get(readsRoot)!
      const enough = [...byOut.entries()].filter(([, signers]) => signers.size >= policy.threshold)
      if (enough.length === 0) continue
      const reads = await this.#readJson(readsRoot, strict)
      if (reads === undefined || !(await this.#valid(d, request, reads, view))) continue
      for (const [outputRoot, signers] of enough) qualifying.push({ outputRoot, readsRoot, reads, signers: [...signers].sort() })
    }
    const outputs = new Set(qualifying.map(q => q.outputRoot))
    if (outputs.size > 1) {
      this.#options.onDispute?.({ request, drvHash: keys.drvHash, outputs: qualifying.map(({ reads: _reads, ...q }) => q) })
      return 'disputed'
    }
    if (qualifying.length === 0) return null
    const output = await this.#readJson(qualifying[0]!.outputRoot, strict)
    if (output === undefined) return null
    return {
      request, keys, output,
      outputRoot: qualifying[0]!.outputRoot,
      readsRoot: qualifying[0]!.readsRoot,
      basis: 'claimed',
      claimers: [...new Set(qualifying.flatMap(q => q.signers))].sort(),
      reads: qualifying[0]!.reads,
      ...(d.queriesLog === true ? { view } : {}),
    }
  }

  #learn(a: DerivationAnswer, view: DeriveView | undefined): void {
    this.#answers.set(a.keys.execKey, a)
    if (view !== undefined) this.#validIn.set(a.keys.execKey, new WeakSet([view.topics]))
    this.#options.onAnswer?.(a)
  }

  /**
   * A stored JSON value that links every content it names (as `#executed` stores it, so that
   * holding the root's closure is holding what it names); anything else counts as absent. Absent
   * content is skipped, or (`strict`) fetched: the fold waits for it.
   */
  async #readJson(ref: string, strict = false): Promise<JsonValue | undefined> {
    const m = CAS_REF.exec(ref)
    if (m === null) return undefined
    const node = await this.#options.cas.get(m[1]!, 'any')
    if (node === null) {
      if (strict) throw new MissingDependencyError(m[1]!, 'cas')
      return undefined
    }
    let value: JsonValue
    try { value = JSON.parse(new TextDecoder().decode(node.bytes)) as JsonValue } catch { return undefined }
    const links = new Set(node.links)
    return contentResourceHashes([value]).every(h => links.has(h)) ? value : undefined
  }

  /**
   * A run reads only what its request names (inputs, context, a claimed read set) and its
   * descriptor: the reducer that asked could read all of it, so it is held wherever the fold runs.
   * Anything else it reaches for ends it `content:undeclared`, which `#execute` treats as a fault of
   * the run, never as its outcome: a replica that trusted a claim would otherwise fold differently.
   */
  #invoke(d: MachineDescriptor, method: 'derive' | 'query', state: JsonValue, payload: JsonValue, view: DeriveView | undefined) {
    const partition = this.#options.partition ?? 'public'
    // A host that queries the log reads it as the asking reducer does: its topics, through their programs
    const log = d.queriesLog === true ? view : undefined
    if (d.queriesLog === true && log === undefined) throw new Error('DERIVE_VIEW_REQUIRED')
    return this.#options.sandbox.invoke({
      contentReads: { declared: contentResourceHashes([state, payload, d.emulator, d.host.module, d.host.imports, ...(log === undefined ? [] : [log.topics as JsonValue, log.imports as JsonValue])]) },
      imports: { ...log?.imports, ...d.host.imports, [HOST_SPECIFIER]: d.host.module },
      ...(log?.topicBindings === undefined ? {} : { topicBindings: log.topicBindings }),
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      // The host imports `chronolog:machine` whatever it is asked; only `derive` opens a machine
      machine: { emulators: [CAS_REF.exec(d.emulator)![1]!], maxRamBytes: d.maxRamBytes },
      moduleSpecifier: HOST_SPECIFIER,
      exportName: 'default',
      method,
      logId: this.#options.logId ?? null,
      state,
      payload,
      topics: log?.topics ?? {},
      executionState: null,
      // The view is already what the asking reducer may read (its domain's readable topics)
      publicOnly: log === undefined && partition === 'public',
      cas: this.#options.cas,
      casPartition: partition,
      readOnly: method === 'query',
      maxMemoryBytes: 256 * 1024 * 1024,
      maxFuel: d.maxFuel,
      reportUsage: true,
    })
  }

  /**
   * Whether a run that read `reads` would read the same in this request's context (and, for a
   * descriptor that queries the log, in this view): the descriptor's `valid` query decides.
   */
  async #valid(d: MachineDescriptor, request: DeriveRequest, reads: JsonValue, view: DeriveView | undefined): Promise<boolean> {
    const res = await this.#invoke(d, 'query', request.context, { query: 'valid', inputs: request.inputs, reads }, view)
    return res.ok && res.value === true
  }

  /**
   * Run it: the descriptor's host `derive`, which answers `{ output, reads }`. A run that fails in
   * the guest is an output too (it fails for everyone); it read nothing anyone can rely on, so its
   * read set is the whole context.
   */
  async #execute(d: MachineDescriptor, request: DeriveRequest, view: DeriveView | undefined): Promise<{ output: JsonValue; reads: JsonValue }> {
    const res = await this.#invoke(d, 'derive', null, { inputs: request.inputs, context: request.context, emulator: d.emulator }, view)
    if (!res.ok && (res.code === 'content:undeclared' || !(this.#options.isDeterministicCode?.(res.code) ?? false))) {
      // Not the run's outcome but this device's: the fold waits and tries again
      throw new FoldInterruptedError({ reason: 'host-fault', detail: `DERIVATION_RUN_FAILED:${res.code}${res.detail === undefined ? '' : `: ${res.detail}`}` })
    }
    const v = res.ok ? res.value as { output?: JsonValue; reads?: JsonValue } | null : null
    if (v !== null && typeof v === 'object' && 'output' in v && v.output !== undefined && v.reads !== undefined) return { output: v.output, reads: v.reads }
    return { output: { rejected: res.ok ? 'derive:invalid_output' : res.code }, reads: { context: request.context } }
  }
}

/** The execution claims seen in a log, by derivation: feed it every fact before the fold reaches it. */
export class DerivationClaimIndex {
  readonly #byDrv = new Map<string, DerivationClaim[]>()
  readonly #seen = new Set<string>()

  ingest(fact: SignedFact): void {
    // Most facts carry no claim: checking the signature again for them is work for nothing
    if (!fact.parts.some(p => p.kind === 'assertion' && p.relation === 'claim')) return
    for (const c of extractClaimAssertions(fact)) {
      if (c.kind !== 'execution') continue
      const drvHash = CAS_REF.exec(c.derivationHash)?.[1] ?? c.derivationHash
      const ctx = c.context as { readonly reads?: unknown } | null
      const readsRoot = ctx !== null && typeof ctx === 'object' && typeof ctx.reads === 'string' && CAS_REF.test(ctx.reads) ? ctx.reads : null
      const key = `${c.factId}:${drvHash}:${c.outputRoot}:${readsRoot}`
      if (this.#seen.has(key)) continue
      this.#seen.add(key)
      let list = this.#byDrv.get(drvHash)
      if (list === undefined) this.#byDrv.set(drvHash, list = [])
      list.push({ signerHex: c.signerHex, outputRoot: c.outputRoot, readsRoot, factId: c.factId })
    }
  }

  claims(drvHash: string): readonly DerivationClaim[] {
    return this.#byDrv.get(drvHash) ?? []
  }
}
