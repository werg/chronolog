import { utf8 } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import type { SignedFact } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import { deriveKeys, deriveRecord, type DeriveHost, type DeriveKeys, type DeriveRequest, type DeriveRefusal } from './derive-bridge.js'
import { MACHINE_PROFILE, readMachineDescriptor, type MachineDescriptor } from './machine-derivation.js'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import type { ReducerInvocationInput, ReducerInvocationResult } from './quickjs-sandbox.js'

/**
 * Who a replica believes about derivation outputs.
 *
 * - `execute`: nobody; every derivation runs here (the reference: claims are never needed).
 * - `trust`: an output that at least `threshold` of `trustedSigners` claimed, and that the
 *   descriptor finds valid for this request's context, is taken as is; otherwise it runs here.
 *
 * An honest claim gives the output execution would, so replicas with different policies agree on
 * every state; a dishonest one is caught by any replica that executes (see the challenge path).
 */
export type DerivePolicy =
  | { readonly mode: 'execute' }
  | { readonly mode: 'trust'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }

export interface DerivationClaim {
  readonly signerHex: string
  readonly outputRoot: string
  readonly factId: string
}

/** How this replica knows an answer: it ran it, or it took a valid eligible claim (provisional until challenge-free). */
export type DerivationBasis = 'executed' | 'claimed'

export interface DerivationAnswer {
  readonly request: DeriveRequest
  readonly keys: DeriveKeys
  readonly output: JsonValue
  /** The output as stored (`cas:sha256-`): what a claim names. */
  readonly outputRoot: string
  readonly basis: DerivationBasis
  /** For a claimed answer: the signers whose claim it took. */
  readonly claimers: readonly string[]
}

export interface DerivationTableOptions {
  readonly cas: ContentAddressedStore
  readonly sandbox: { invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> }
  /** Descriptors (`cas:sha256-`) the binding may ask for. */
  readonly allowed: ReadonlySet<string>
  readonly policy: DerivePolicy
  /** The claims this replica has seen for a derivation (see `DerivationClaimIndex`). */
  readonly claims?: (drvHash: string) => readonly DerivationClaim[]
  readonly partition?: CasPartition
  readonly logId?: string | null
  /** Called once per answer as it becomes known. */
  readonly onAnswer?: (answer: DerivationAnswer) => void
  /** Called each time an invocation is given an answer. */
  readonly onUse?: (answer: DerivationAnswer) => void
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

  constructor(options: DerivationTableOptions) {
    if (options.policy.mode === 'trust' && !(Number.isSafeInteger(options.policy.threshold) && options.policy.threshold >= 1)) {
      throw new Error('DERIVE_POLICY_THRESHOLD_INVALID')
    }
    this.#options = options
  }

  #refusal(request: DeriveRequest): DeriveRefusal | null {
    if (!this.#options.allowed.has(request.fn)) return { error: 'DERIVE_FN_NOT_GRANTED' }
    return null
  }

  #keys(request: DeriveRequest, d: MachineDescriptor): DeriveKeys {
    return deriveKeys(request, { profile: d.profile, maxMemoryBytes: d.maxRamBytes, maxFuel: d.maxFuel })
  }

  answer(request: DeriveRequest): { readonly output: JsonValue } | DeriveRefusal | undefined {
    const refusal = this.#refusal(request)
    if (refusal !== null) return refusal
    const d = this.#descriptors.get(request.fn)
    if (d === undefined) return undefined
    const a = this.#answers.get(this.#keys(request, d).execKey)
    if (a === undefined) return undefined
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

  async resolve(request: DeriveRequest): Promise<void> {
    if (this.#refusal(request) !== null) return
    const d = await this.#descriptor(request.fn)
    const keys = this.#keys(request, d)
    if (this.#answers.has(keys.execKey)) return
    const policy = this.#options.policy
    if (policy.mode === 'trust') {
      for (const c of this.#candidates(keys.drvHash, policy)) {
        const output = await this.#readOutput(c.outputRoot)
        if (output === undefined) continue
        if (await this.#valid(d, request, output)) {
          this.#learn({ request, keys, output, outputRoot: c.outputRoot, basis: 'claimed', claimers: c.signers })
          return
        }
      }
    }
    const output = await this.#execute(d, request)
    const outputRoot = `cas:sha256-${await this.#options.cas.put(utf8(canonicalJson(output)), [], this.#options.partition ?? 'public')}`
    this.#learn({ request, keys, output, outputRoot, basis: 'executed', claimers: [] })
  }

  #learn(a: DerivationAnswer): void {
    this.#answers.set(a.keys.execKey, a)
    this.#options.onAnswer?.(a)
  }

  /** Outputs eligible signers claimed, by support (most first), then by output root. */
  #candidates(drvHash: string, policy: Extract<DerivePolicy, { mode: 'trust' }>): { outputRoot: string; signers: string[] }[] {
    const byOutput = new Map<string, Set<string>>()
    for (const c of this.#options.claims?.(drvHash) ?? []) {
      if (!policy.trustedSigners.has(c.signerHex)) continue
      let set = byOutput.get(c.outputRoot)
      if (set === undefined) byOutput.set(c.outputRoot, set = new Set())
      set.add(c.signerHex)
    }
    return [...byOutput.entries()]
      .filter(([, s]) => s.size >= policy.threshold)
      .sort((a, b) => b[1].size - a[1].size || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([outputRoot, s]) => ({ outputRoot, signers: [...s].sort() }))
  }

  async #readOutput(ref: string): Promise<JsonValue | undefined> {
    const m = CAS_REF.exec(ref)
    if (m === null) return undefined
    const node = await this.#options.cas.get(m[1]!, 'any')
    if (node === null) return undefined
    try { return JSON.parse(new TextDecoder().decode(node.bytes)) as JsonValue } catch { return undefined }
  }

  #invoke(d: MachineDescriptor, method: 'derive' | 'query', state: JsonValue, payload: JsonValue) {
    const partition = this.#options.partition ?? 'public'
    return this.#options.sandbox.invoke({
      imports: { ...d.host.imports, [HOST_SPECIFIER]: d.host.module },
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      // The host imports `chronolog:machine` whatever it is asked; only `derive` opens a machine
      machine: { emulators: [CAS_REF.exec(d.emulator)![1]!], maxRamBytes: d.maxRamBytes },
      moduleSpecifier: HOST_SPECIFIER,
      exportName: 'default',
      method,
      logId: this.#options.logId ?? null,
      state,
      payload,
      topics: {},
      executionState: null,
      publicOnly: partition === 'public',
      cas: this.#options.cas,
      casPartition: partition,
      readOnly: method === 'query',
      maxMemoryBytes: 256 * 1024 * 1024,
      maxFuel: d.maxFuel,
      reportUsage: true,
    })
  }

  /** Whether a claimed output holds for this request's context: the descriptor's `valid` query decides. */
  async #valid(d: MachineDescriptor, request: DeriveRequest, output: JsonValue): Promise<boolean> {
    const res = await this.#invoke(d, 'query', request.context, { query: 'valid', inputs: request.inputs, output })
    return res.ok && res.value === true
  }

  /** Run it: the descriptor's host `derive`. A run that fails in the guest is an output too: it fails for everyone. */
  async #execute(d: MachineDescriptor, request: DeriveRequest): Promise<JsonValue> {
    const res = await this.#invoke(d, 'derive', null, { inputs: request.inputs, context: request.context, emulator: d.emulator })
    if (res.ok) return res.value
    return { rejected: res.code }
  }
}

/** The execution claims seen in a log, by derivation: feed it every fact before the fold reaches it. */
export class DerivationClaimIndex {
  readonly #byDrv = new Map<string, DerivationClaim[]>()
  readonly #seen = new Set<string>()

  ingest(fact: SignedFact): void {
    for (const c of extractClaimAssertions(fact)) {
      if (c.kind !== 'execution') continue
      const drvHash = CAS_REF.exec(c.derivationHash)?.[1] ?? c.derivationHash
      const key = `${c.factId}:${drvHash}:${c.outputRoot}`
      if (this.#seen.has(key)) continue
      this.#seen.add(key)
      let list = this.#byDrv.get(drvHash)
      if (list === undefined) this.#byDrv.set(drvHash, list = [])
      list.push({ signerHex: c.signerHex, outputRoot: c.outputRoot, factId: c.factId })
    }
  }

  claims(drvHash: string): readonly DerivationClaim[] {
    return this.#byDrv.get(drvHash) ?? []
  }
}
