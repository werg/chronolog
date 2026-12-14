import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { computeDerivationHash, type ComputePriority, type DerivationRecordV2 } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeCasHash } from '@chronolog/records'

/**
 * `chronolog:derive`: a reducer asks for the output of a pinned derivation, and gets it.
 *
 *     import { derive } from 'chronolog:derive'
 *     const out = derive({ fn, inputs, context })
 *
 * `fn` names a descriptor (a CAS reference whose profile says how it runs, see `machine-derivation`);
 * `inputs` are the derivation's inputs (its identity: the claim key); `context` is state the run
 * may read besides (a topic state, such as a drive), which is not part of the claim key: a claimed
 * output says what it read of the context, and the descriptor's own `valid` query decides whether
 * a given context agrees with that, so one claim serves every context that agrees with what it read.
 *
 * The answer is known or it is not. Known: `derive` returns it synchronously. Not yet known: the
 * invocation ends with an uncatchable `DerivationPendingError`, its host resolves the request (an
 * eligible claim valid for this context, or executing it), and the invocation runs again. Every
 * path gives the same output for an honest claim; the guest is charged for the request and the
 * output only, so its fuel does not depend on which path a replica took.
 */
export const DERIVE_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _derive = _h.deriveRun;
const _parse = JSON.parse, _stringify = JSON.stringify, _TypeError = TypeError;
delete _h.deriveRun;
export function derive(request) {
  if (request === null || typeof request !== 'object' || typeof request.fn !== 'string') throw new _TypeError('DERIVE_REQUEST_INVALID');
  return _parse(_derive(_stringify({ fn: request.fn, inputs: request.inputs ?? null, context: request.context ?? null })));
}
`

export const DERIVE_BUILTIN_DESCRIPTOR = JSON.stringify({
  builtin: 'chronolog:derive',
  version: 1,
  shim: DERIVE_MODULE_SHIM,
  key: 'chronolog-drv/v2 { profile from the descriptor, fn, inputs: [{ name: "inputs", ref: cas(canonicalJson(inputs)) }], params: {}, limits from the descriptor }',
  context: 'not in the key; an executed answer is cached per (key, cas(canonicalJson(context)))',
  metering: 'hostBytesFuel(request bytes + output bytes) + one host call',
  pending: 'uncatchable: the invocation ends, its host resolves the request, the invocation runs again',
})
export const DERIVE_BUILTIN_ID = `chronolog:derive@1:${bytesToHex(sha256Sync(utf8(DERIVE_BUILTIN_DESCRIPTOR)))}`

export interface DeriveRequest {
  readonly fn: string
  readonly inputs: JsonValue
  readonly context: JsonValue
}

/** What a request is: its derivation (the claim key) and its context's hash (with the key, the execution key). */
export interface DeriveKeys {
  readonly drvHash: string
  readonly contextHash: string
  readonly execKey: string
}

export interface DeriveDescriptorLimits {
  readonly profile: DerivationRecordV2['profile']
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

export function deriveInputsRef(inputs: JsonValue): string {
  return `cas:sha256-${computeCasHash(utf8(canonicalJson(inputs)))}`
}

export function deriveRecord(request: DeriveRequest, limits: DeriveDescriptorLimits): DerivationRecordV2 {
  return {
    format: 'chronolog-drv/v2',
    profile: limits.profile,
    fn: request.fn,
    inputs: [{ name: 'inputs', ref: deriveInputsRef(request.inputs) }],
    params: {},
    limits: { maxMemoryBytes: limits.maxMemoryBytes, maxFuel: limits.maxFuel },
  }
}

export function deriveKeys(request: DeriveRequest, limits: DeriveDescriptorLimits): DeriveKeys {
  const drvHash = computeDerivationHash(deriveRecord(request, limits))
  const contextHash = computeCasHash(utf8(canonicalJson(request.context)))
  return { drvHash, contextHash, execKey: `${drvHash}:${contextHash}` }
}

/**
 * What the asking invocation reads of the log: its topics, the programs that answer queries on
 * them, and the import map they resolve through. A descriptor that queries the log
 * (`MachineDescriptor.queriesLog`) runs against it, so its host's `ctx.query` sees exactly what the
 * reducer's would; any other descriptor never sees it.
 */
export interface DeriveView {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly topicBindings?: Readonly<Record<string, { readonly module: string; readonly export?: string; readonly config?: JsonValue; readonly closedImports?: boolean }>> | undefined
  readonly imports: Readonly<Record<string, string>>
}

/** A deterministic refusal the guest sees as a thrown error (a descriptor it may not run, a malformed request). */
export interface DeriveRefusal { readonly error: string }

/**
 * The host side of `chronolog:derive` for one invocation (see `DerivationTable`). `answer` is
 * synchronous: an output, a refusal, or undefined (not known yet: the invocation is interrupted
 * and `resolve` runs before it is tried again). Both get the invocation's `view` of the log.
 * A guest use also identifies its fact for the invocation's attestation collector.
 */
export interface DeriveHost {
  answer(request: DeriveRequest, view?: DeriveView, factId?: string): { readonly output: JsonValue } | DeriveRefusal | undefined
  /**
   * Learn the answer (a claim, a proof, or a run here), for the fold of `factId`. May instead
   * interrupt the fold (`FoldInterruptedError`): `derivation-pending` when this replica leaves an
   * unclaimed step of another device's fact unexecuted for now. The guest never sees either.
   */
  resolve(request: DeriveRequest, view?: DeriveView, factId?: string, scheduling?: DeriveScheduling): Promise<void>
}

/**
 * How the runs a resolution starts are scheduled on a pooled reducer host (`WorkerReducerHost`):
 * the priority of the call that asked, and whether that call waits on them (`nested`: a run its
 * parent is suspended on never queues). Scheduling only: never part of a key, memo or result.
 */
export interface DeriveScheduling {
  readonly priority?: ComputePriority
  readonly nested?: boolean
}

const PENDING_BRAND = Symbol.for('chronolog.derivation-pending')

/** The invocation needs a derivation's output it does not have yet. Never visible to the guest. */
export class DerivationPendingError extends Error {
  readonly code = 'DERIVATION_PENDING' as const
  readonly [PENDING_BRAND] = true
  constructor(readonly request: DeriveRequest) {
    super(`DERIVATION_PENDING:${request.fn}`)
    this.name = 'DerivationPendingError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (PENDING_BRAND in value || Object.prototype.isPrototypeOf.call(DerivationPendingError.prototype, value))
  }
}
