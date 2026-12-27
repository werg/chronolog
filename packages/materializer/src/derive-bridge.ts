import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { computeDerivationHash, type ComputePriority, type DerivationRecord } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeCasHash } from '@chronolog/records'

/**
 * `chronolog:derive`: a reducer asks for the output of a pinned derivation, and gets it.
 *
 *     import { derive } from 'chronolog:derive'
 *     const out = derive({ fn, inputs, context })
 *     const { output, reads } = derive({ fn, inputs, context, reads: true })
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
 *
 * With `reads: true` it returns `{ output, reads }`: the answer's read set (`DeriveReadSet`), the
 * same whether this replica ran the derivation or took a claim, and charged like the output.
 */
export const DERIVE_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _derive = _h.deriveRun;
const _parse = JSON.parse, _stringify = JSON.stringify, _TypeError = TypeError;
delete _h.deriveRun;
export function derive(request) {
  if (request === null || typeof request !== 'object' || typeof request.fn !== 'string') throw new _TypeError('DERIVE_REQUEST_INVALID');
  const wire = { fn: request.fn, inputs: request.inputs ?? null, context: request.context ?? null };
  if (request.reads === true) wire.reads = true;
  return _parse(_derive(_stringify(wire)));
}
`

export const DERIVE_BUILTIN_DESCRIPTOR = JSON.stringify({
  builtin: 'chronolog:derive',
  version: 2,
  shim: DERIVE_MODULE_SHIM,
  key: 'chronolog-drv/v2 { profile from the descriptor, fn, inputs: [{ name: "inputs", ref: cas(canonicalJson(inputs)) }], params: {}, limits from the descriptor }',
  context: 'not in the key; an executed answer is cached per (key, cas(canonicalJson(context)))',
  metering: 'hostBytesFuel(request bytes + answer bytes) + one host call',
  reads: 'with reads: true, the answer is { output, reads }: the read set as the replica verified it, never part of the key',
  pending: 'uncatchable: the invocation ends, its host resolves the request, the invocation runs again',
})
export const DERIVE_BUILTIN_ID = `chronolog:derive@2:${bytesToHex(sha256Sync(utf8(DERIVE_BUILTIN_DESCRIPTOR)))}`

export interface DeriveRequest {
  readonly fn: string
  readonly inputs: JsonValue
  readonly context: JsonValue
  /** Answer `{ output, reads }` with the read set (`DeriveReadSet`). Not part of any key. */
  readonly reads?: boolean
}

/**
 * One path a derivation looked up in the drive of its context, by what is there: its kind, the
 * content address its bytes are stored under (a blob root, or a page root at the file's page
 * size; null for a directory or an empty file), its size, and a symlink's target. Never the inode,
 * version or modification time: the same bytes written again later give the same entry.
 */
export interface DeriveReadEntry {
  readonly kind: 'file' | 'dir' | 'symlink'
  readonly contentRef: string | null
  readonly size: number
  readonly target?: string
}

/**
 * What a derivation read (`derive({ ..., reads: true })`): each drive path it looked up (null: not
 * there), and whether it read nothing of its context or the log (`pure`). Built from the answer's
 * stored read set and the request's context, which the replica checked against each other, so an
 * executing and a trusting replica report the same. At most `MAX_DERIVE_READ_ENTRIES` paths.
 * A descriptor whose read set names no drive paths (a pinned process, a machine) reports none.
 */
export interface DeriveReadSet {
  readonly entries: Readonly<Record<string, DeriveReadEntry | null>>
  readonly pure: boolean
}

/** The most paths a `DeriveReadSet` names: a stored read set is at most 64 KiB, so it never holds more. */
export const MAX_DERIVE_READ_ENTRIES = 1024

/** A host's answer: the output, and the read set when the request asked for it. */
export interface DeriveAnswer {
  readonly output: JsonValue
  readonly reads?: DeriveReadSet | null
}

/** What a request is: its derivation (the claim key) and its context's hash (with the key, the execution key). */
export interface DeriveKeys {
  readonly drvHash: string
  readonly contextHash: string
  readonly execKey: string
}

export interface DeriveDescriptorLimits {
  readonly profile: DerivationRecord['profile']
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

export function deriveInputsRef(inputs: JsonValue): string {
  return refOf(canonicalJson(inputs))
}
const refOf = (json: string): string => `cas:sha256-${computeCasHash(utf8(json))}`

export function deriveRecord(request: DeriveRequest, limits: DeriveDescriptorLimits): DerivationRecord {
  return recordOf(request.fn, deriveInputsRef(request.inputs), limits)
}

function recordOf(fn: string, inputsRef: string, limits: DeriveDescriptorLimits): DerivationRecord {
  return {
    format: 'chronolog-drv/v2',
    profile: limits.profile,
    fn,
    inputs: [{ name: 'inputs', ref: inputsRef }],
    params: {},
    limits: { maxMemoryBytes: limits.maxMemoryBytes, maxFuel: limits.maxFuel },
  }
}

/** The requests a `DeriveKeyMemo` keeps, and the longest one. */
const KEYS_KEPT = 16
const KEYS_KEPT_CHARS = 1 << 16

/**
 * The keys of the requests asked for last, by the requests' content. A call asks for the keys of one
 * request at every stage (known already? resolve it; run it; its read set; its answer), so they are
 * hashed once for all of them. Compared by content, so a caller that changes its request object gets
 * the keys of what it holds now. One memo per descriptor set: a descriptor (`fn`) fixes its limits.
 */
export class DeriveKeyMemo {
  readonly #kept = new Map<string, DeriveKeys>()

  keys(request: DeriveRequest, limits: DeriveDescriptorLimits): DeriveKeys {
    const inputs = canonicalJson(request.inputs), context = canonicalJson(request.context)
    // Canonical JSON holds no raw control character
    const text = `${request.fn}\0${inputs}\0${context}`
    let keys = this.#kept.get(text)
    if (keys !== undefined) return keys
    const drvHash = computeDerivationHash(recordOf(request.fn, refOf(inputs), limits))
    const contextHash = computeCasHash(utf8(context))
    keys = { drvHash, contextHash, execKey: `${drvHash}:${contextHash}` }
    if (text.length <= KEYS_KEPT_CHARS) {
      if (this.#kept.size >= KEYS_KEPT) this.#kept.delete(this.#kept.keys().next().value!)
      this.#kept.set(text, keys)
    }
    return keys
  }
}

/**
 * What the asking invocation reads of the log: its topics, the programs that answer queries on
 * them, and the import map they resolve through. A descriptor that queries the log
 * (`MachineDescriptor.queriesLog`) runs against it, so its host's `ctx.query` sees exactly what the
 * reducer's would; any other descriptor never sees it.
 */
export interface DeriveView {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly topicBindings?: Readonly<Record<string, { readonly module: string; readonly export?: string; readonly config?: JsonValue; readonly closedImports?: boolean; readonly imports?: Readonly<Record<string, string>>; readonly interpreter?: string }>> | undefined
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
  answer(request: DeriveRequest, view?: DeriveView, factId?: string): DeriveAnswer | DeriveRefusal | undefined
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
  /**
   * Throws when a fact before the asking one may still change what the asking one read (kernel
   * `beforeWork`). Called with `true` when an eligible claim of this step does not hold here: it was
   * made at the fact's turn, so what a run ahead of that turn read is in doubt.
   */
  readonly beforeWork?: (doubted?: boolean) => void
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
