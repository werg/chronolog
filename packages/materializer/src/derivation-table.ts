import { base64ToBytes, bytesToBase64, perfCount, utf8 } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import { FoldInterruptedError, jetRunsOnWorkers, type ChronologJet, type ComputePriority, type ExecutionProfileId, type JetRegistry, type PendingStep, type SignedFact, type UsageVector } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, contentResourceHashes, parseCasRef, prefetchMerklePages, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { CONTINUATION_PROFILE, readContinuationDescriptor, type ContinuationDescriptor,
  type ContinuationRunner, type ContinuationRunners } from './continuation-descriptor.js'
import { checkedContinuationOutput, continuationStepNode, MAX_CONTINUATION_STEPS_PER_CALL,
  prepareContinuation, type ContinuationOutput } from './continuation-chain.js'
import { DeriveKeyMemo, deriveInputsRef, deriveRecord, type DeriveAnswer, type DeriveHost, type DeriveKeys, type DeriveReadSet, type DeriveRequest, type DeriveRefusal, type DeriveScheduling, type DeriveView } from './derive-bridge.js'
import { MACHINE_PROFILE, readMachineDescriptor, type MachineDescriptor } from './machine-derivation.js'
import type { MachineWorkingSet } from './machine-bridge.js'
import { encodeMachineHotPages, parseMachineHotPages } from './machine-hot-pages.js'
import { readWasiProcessDescriptor, WASI_PROCESS_PROFILE, type WasiProcessDescriptor } from './wasi-process-derivation.js'
import {
  describeWasiProcV3Reads, fitsWasiProcV3Output, isWasiProcV3Refusal, namesNoReads, readWasiProcV3Descriptor, validateWasiProcV3Reads, wasiProcV3Packages,
  storedWasiProcV3Reads, WASI_PROC_V3_PROFILE, WASI_PROC_V3_READ_SET_LIMITS, type ProcTopicQueryFn, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import { runDerivationJob, type DerivationJob, type DerivationJobEnv, type DerivationJobResult } from './derivation-job.js'
export { runDerivationJob }
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import type { ReducerInvocationInput, ReducerInvocationResult } from './quickjs-sandbox.js'
import { prefetchVfsDrive, wasiDriveRoot } from './wasi-proc-v3-vfs.js'
import { wasiProgramBuilds, type ProgramBuilds } from './program-builds.js'
import type { WasiRunLane } from './wasi-run-lane.js'
export {
  BUILD_FORMAT_PREFIX, buildKey, continuationBuildKey, isContinuationBuildOf, WASM_CONTINUATION_BUILD_FORMAT, type BuildSpec, type ProgramBuilds, type ProgramBuildClaim,
} from './program-builds.js'
export { prefetchVfsDrive } from './wasi-proc-v3-vfs.js'
export { readWasiProcV3Descriptor, wasiProcV3Packages } from './wasi-proc-v3.js'
export { clearWarmContinuationInstances, warmMerkleMemoryFromStream, warmWasiContinuationProgram, warmWasiContinuationProgramFromStream } from './wasi-proc-v3-quantum.js'
export { buildContinuationProgram } from './wasi-proc-v3-quantum.js'
export type { WasmContinuationCompileOptions } from './wasm-continuation-compiler.js'
import { WASM_LINKED_HOST_CHECKPOINT_FORMAT, WASM_MERKLE_CHECKPOINT_FORMAT, warmMerkleMemoryFromStream, warmWasiContinuationProgramFromStream } from './wasi-proc-v3-quantum.js'
import { adoptWasiProcessProof, type WasiProcessProof, type WasiProcessProofOptions } from './wasi-process-proof.js'
import type { WasiProcessVerifierSource } from './wasi-process-verifier.js'
import { MissingDependencyError } from './sandbox-errors.js'

function isWasiQuantum(inputs: JsonValue): boolean {
  if (inputs === null || typeof inputs !== 'object' || !('quantum' in inputs)) return false
  const quantum = inputs.quantum
  return quantum != null && typeof quantum === 'object' && !Array.isArray(quantum)
}

/** A granted ref names content that is no descriptor. The reducer sees `DERIVE_DESCRIPTOR_INVALID`. */
class NoDescriptorError extends Error {
  constructor(fn: string) {
    super(`DERIVE_DESCRIPTOR_INVALID:${fn}`)
    this.name = 'NoDescriptorError'
  }
}

/**
 * A descriptor's fields, or null where the content can be no descriptor in any version: it is not
 * JSON, or not an object. Only that is an outcome every version agrees on. An object this version
 * cannot read (a format, profile, field or value it does not know) stops the fold instead: a later
 * version may run it.
 */
function parseDescriptor(bytes: Uint8Array): { readonly profile?: unknown } | null {
  let raw: unknown
  try { raw = JSON.parse(new TextDecoder().decode(bytes)) } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
  return raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : null
}

// The terminal consumes only the bytes of a stdin delivery. Every other delivery can be
// retained verbatim in the checkpoint, including its provenance. This local index never
// replaces the full request keys that identify an execution or a signed claim.
function quantumCandidate(request: DeriveRequest, keys: DeriveKeys) {
  const { timeMs, intentId, quantum, ...rest } = request.inputs as Record<string, JsonValue>
  const q = quantum as Record<string, JsonValue>
  const deliveries = Array.isArray(q.deliveries) ? q.deliveries.map((item: JsonValue) => {
    if (item === null || typeof item !== 'object' || !('kind' in item) || item.kind !== 'stdin' || typeof item.data !== 'string') return item
    const { opId: _id, timestampMs: _time, ...stdin } = item
    return stdin
  }) : undefined
  const hash = deriveInputsRef({ ...rest, quantum: deliveries === undefined ? q : { ...q, deliveries } })
  return { key: request.fn + ':' + keys.contextHash + ':' + hash, timeMs, intentId }
}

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
 * Continuations always require local execution. Their claims are provenance only. A
 * claims-only replica waits at a continuation, even with a registered implementation.
 *
 * A run's identity is its derivation and its read set (what it observed of the context, with the
 * values it saw): a claim names both (`context.reads`), so claims made against different contexts
 * are claims about different runs, and a signer equivocates exactly when it claims two outputs for
 * one (derivation, read set). An honest claim gives the output execution would, so replicas with
 * different policies agree on every state; a dishonest one is caught by any replica that executes.
 */
export type DerivePolicy =
  | { readonly mode: 'execute' }
  | { readonly mode: 'trust' | 'claims-only'; readonly trustedSigners: ReadonlySet<string> | '*'; readonly threshold: number }

type ClaimPolicy = Extract<DerivePolicy, { mode: 'trust' | 'claims-only' }>

export interface DerivationClaim {
  /**
   * Profile named by the signed claim (`runtime`). A claim that names none (`null`, as Chronolog wrote
   * before b8781dde) counts for nothing: page logs carried over keep only re-tagged claims.
   */
  readonly runtime: string | null
  readonly signerHex: string
  readonly outputRoot: string
  /** The claimed run's read set (`cas:sha256-`); a claim without one cannot be checked and counts for nothing. */
  readonly readsRoot: string | null
  readonly factId: string
  /** Domain label of the fact carrying this claim (`'public'` or a private key-group id). */
  readonly label?: string
  /** The author's time of the fact that carried the claim, when it names one. */
  readonly atMs?: number
  /**
   * A machine run's working sets (`cas:sha256-`, `MACHINE_HOT_PAGES_FORMAT`): advice a replica that
   * runs the step, or the next one, prefetches by. No claim key or output commits to it.
   */
  readonly hotPages?: string
  /** For private-domain claims: sealed `authored-content-v1` ContentReferences for output and reads JSON. */
  readonly outputContentRef?: JsonValue
  readonly readsContentRef?: JsonValue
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
  /**
   * The disproved claim's key (its run, read set and output): kept by the session
   * (`isDisproved`), so a replica that reopens never takes that claim again.
   */
  readonly disproof: string
  readonly claimedOutputRoot: string
  readonly executedOutputRoot: string
  readonly claimers: readonly string[]
}

/**
 * How this replica knows an answer: it ran it, it took a valid eligible claim (provisional until
 * challenge-free), or it checked a process proof of the run (as final as running it: the receipt
 * proves the pinned engine's execution, and the replica bound it to its own descriptor, inputs,
 * package programs and context).
 */
export type DerivationBasis = 'executed' | 'claimed' | 'proven'

/** What `verifyClaimed` ran, kept across its calls. */
export interface VerifyTally {
  verified: number
  readonly overturned: DerivationOverturn[]
}

export interface DerivationAnswer {
  /** The executed descriptor's profile, carried unchanged by publication and verification. */
  readonly profile: DerivationDescriptor['profile']
  readonly request: DeriveRequest
  readonly keys: DeriveKeys
  readonly output: JsonValue
  /** The output as stored (`cas:sha256-`): what a claim names. */
  readonly outputRoot: string
  /** The run's read set as stored (`cas:sha256-`): the claim's `context.reads`. */
  readonly readsRoot: string
  /** The exact reads stored under readsRoot, used to validate a later log view. */
  readonly reads: JsonValue
  /** Only machine descriptors opting into log queries may retain this view. */
  readonly view?: DeriveView | undefined
  /** For a locally executed pinned continuation, the persisted step that can be resumed here. */
  readonly continuationStepRef?: string
  readonly basis: DerivationBasis
  /** For a claimed answer: the signers whose claim it took. */
  readonly claimers: readonly string[]
  /** For a proven answer: the receipt of the proof it adopted (`cas:sha256-…`). */
  readonly proofRef?: string
  /**
   * For an executed machine run: the RAM pages it touched (`cas:sha256-`, `MACHINE_HOT_PAGES_FORMAT`),
   * which its claim names beside the read set (`context.hotPages`). Advice, outside every key.
   */
  readonly hotPagesRef?: string
  /** For private-domain runs: sealed `authored-content-v1` ContentReferences for output and reads JSON. */
  readonly outputContentRef?: JsonValue
  readonly readsContentRef?: JsonValue
}

/** How one answer a table holds was obtained (`DerivationTable.step`). */
export interface DerivationStep {
  readonly drvHash: string
  /**
   * `pending`: folded unanswered; `overturned`: its claim was contradicted by running it here (the
   * run's answer is used now); `verified`: claimed, then run here and matched.
   */
  readonly basis: 'executed' | 'claimed' | 'proven' | 'verified' | 'overturned' | 'pending'
  readonly claimers: readonly string[]
  readonly proofRef?: string
}

export interface DerivationTableOptions {
  readonly cas: ContentAddressedStore
  /**
   * Where machine hosts and log queries run; with `runJob` (a reducer host's sandbox) WASI runs go
   * there too, else they run on this thread.
   */
  readonly sandbox: {
    invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult>
    runJob?(job: DerivationJob, env: DerivationJobEnv): Promise<DerivationJobResult>
  }
  /** Descriptors (`cas:sha256-`) the binding may ask for. */
  readonly allowed: ReadonlySet<string>
  /**
   * Refuse every request with this code, as an error the guest sees (deterministic): for a binding
   * whose derivations cannot run here on any replica, such as one in a private domain, whose outputs
   * would be stored and published in the clear.
   */
  readonly refuse?: string
  readonly policy: DerivePolicy
  /** Explicit local consent, by exact descriptor reference, in addition to the binding grant. */
  readonly continuationRunners?: ContinuationRunners
  /** Reexecute up to this many missing predecessors per continuation request after restart (0–255, default 0). */
  readonly maxContinuationReplaySteps?: number
  /** The claims this replica has seen for a derivation (see `DerivationClaimIndex`). */
  readonly claims?: (drvHash: string) => readonly DerivationClaim[]
  /**
   * Answers another table of this replica already holds, by `execKey` (a read of the past folds
   * with them: `LogSession.foldAt`). One it executed or proved is taken as known (a log query's only
   * where its reads are still valid); a claimed one is not: claims decide under this table's policy.
   */
  readonly recorded?: (execKey: string) => DerivationAnswer | undefined
  /**
   * Process proofs this replica has seen for a `wasi-proc-v3` derivation (certificates whose
   * blobs are in `cas`). A proof that binds to the request and whose read set is valid in its
   * context is taken instead of running it, under every policy: no signer is trusted.
   */
  readonly proofs?: (drvHash: string) => readonly WasiProcessProof[]
  /**
   * The pinned process-proof verifier and the jet images this replica trusts: for adopting
   * `proofs`, and behind `chronolog_proc.zk_verify` in the `wasi-proc-v3` runs this table executes.
   */
  readonly processProofs?: WasiProcessProofOptions
  /** A proof that did not bind or verify (diagnostics; the derivation resolves another way). */
  readonly onProofRejected?: (drvHash: string, error: unknown) => void
  /**
   * Fetch the named nodes alone, without what they link, from the log host: a descriptor this
   * table reads, the image a `wasi-proc-v3` descriptor names before it runs or adopts a proof
   * (`#fetchImage`: a run fetches each package only when it reads it), and the claimed-answer JSON nodes (`readsRoot` / `outputRoot`) before giving up on
   * eligible claims in `trust` mode.
   */
  readonly fetchClaimNodes?: (hashes: readonly string[]) => Promise<void>
  /**
   * A claimed answer came with its claimers' working set as advice (`hotPages`, a
   * `chronolog-machine-hot-pages/v1` node): a session may prefetch the pages its machine or process
   * resumes from next while idle (`prefetchAdvised`, docs/LAZY_MEMORY.md#idle-prefetch). Advice
   * only: no output, key or claim depends on it.
   */
  readonly onResumeAdvice?: (hotPages: string) => void
  /**
   * A resident process resumed lazily on this device from the memory `root` (an image of
   * `memoryBytes`) with no advice for it: its run fetched each page block it missed. A session may
   * fetch the rest of the image while idle, which the next steps share all but their written pages
   * with.
   */
  readonly onBlindResume?: (root: string, memoryBytes: number) => void
  /**
   * Fetch the nodes a descriptor (`cas:sha256-…`) names, with what they link, once before the first
   * run of a descriptor this table fetched by itself. A replica that only takes claims never calls it.
   */
  readonly fetchProgram?: (descriptorRef: string) => Promise<void>
  /**
   * Fetch content for a `wasi-proc-v3` run this replica is about to execute, before its first
   * attempt (docs/LAZY_MEMORY.md#run-prefetch): nodes with all they link, or (`links: false`) alone.
   * A cold run would fault on each in turn and start again after each fetch; fetched first, in
   * parallel, it does not. The table asks for its program with all it links, the image node and
   * its packages' roots alone, and the drive files the latest earlier answer of its descriptor
   * read (as the drive holds them now) with all they link, each only while not held. Timing only:
   * a run reads the same with or without it, and a fetch that fails leaves the run to fault on
   * what is missing, as without it.
   */
  readonly prefetchRun?: (hashes: readonly string[], options?: { readonly links?: false; readonly closure?: false | 'adaptive' }) => Promise<unknown>
  /**
   * Optional single-object streaming blob fetch (`GET /getBlob`) for raw Wasm binaries and whole
   * `MerklePageFile` checkpoint memory images, replacing dozens of chunked `getContent` requests
   * with a single immutable, verified HTTP stream. Timing only; falls back to `prefetchRun`.
   */
  readonly fetchBlob?: (rootHash: string, options?: { readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'; readonly encoding?: 'gzip'; readonly signal?: AbortSignal }) => Promise<Response | null>
  /** Optional hint to record CAS hashes verified as held by the host (e.g. from a streamed `MerklePageFile`). */
  readonly onHostHolds?: (hashes: readonly string[]) => void
  /**
   * The latest answer this replica knows for a descriptor (`cas:sha256-…`), executed or claimed (a
   * scratchpad's table: its session's). Its read set names the drive files `prefetchRun` fetches.
   */
  readonly earlierAnswer?: (fn: string) => DerivationAnswer | undefined
  readonly partition?: CasPartition
  /** Private content decryption/sealing bridge for private-domain `ChronologFs` (`/src`) and sealed claims. */
  readonly privateContent?: {
    readonly get: (ref: JsonValue) => Promise<Uint8Array | null>
    readonly seal?: (bytes: Uint8Array, mediaType: string, epoch?: number) => Promise<JsonValue | null>
  }
  /** Envelope epoch of a fact being folded (pins private convergent sealing across epoch rotations). */
  readonly epochForFact?: (factId: string | undefined) => number | undefined
  /**
   * RAM memoization scope (`'public'` or, on a private domain, its key-group id: `'default'` or
   * 64-hex) for pure WASI derivations. On a private domain it also bounds the `$content` bridge:
   * a run reads only content sealed for this group (`ContentReference.group`, absent = default).
   * The RAM memo is process-wide, so a private scope is further keyed by `logId`.
   */
  readonly memoScope?: string
  readonly logId?: string | null
  /** Called once per answer as it becomes known. */
  readonly onAnswer?: (answer: DerivationAnswer) => void
  /** Called each time an invocation is given an answer. */
  readonly onUse?: (answer: DerivationAnswer, factId?: string) => void
  /** Eligible claims disagreed; the answer was executed instead (the evidence for a challenge). */
  readonly onDispute?: (dispute: DerivationDispute) => void
  /** Signers that claimed two outputs for one run; none of their claims count. */
  readonly onEquivocation?: (signerHex: string, drvHash: string, readsRoot: string) => void
  /** A claim this replica disproved before, here or in an earlier session (`DerivationOverturn.disproof`). */
  readonly isDisproved?: (disproof: string) => boolean
  /** A claimed answer `verifyClaimed` contradicted. */
  readonly onOverturn?: (overturn: DerivationOverturn) => void
  /** A claimed answer was run here to check it (`verifyClaimed`, `verifyRequest`), matching or not. */
  readonly onVerify?: (answer: DerivationAnswer) => void
  /** A step is left pending (`defer`): each time a fold stops before it unanswered. */
  readonly onPending?: (drvHash: string) => void
  /** A guest run starts here: once per attempt, so a run restarted for missing content counts again. */
  readonly onRun?: (profile: DerivationDescriptor['profile']) => void
  /** What a guest run this table started used, as its meter counted it (a machine or WASI process). */
  readonly onUsage?: (usage: UsageVector) => void
  /**
   * Whether a failed run's sandbox code is the run's own deterministic outcome (it then becomes
   * the output, `{ rejected: code }`). Any other failure is a fault of this device and interrupts
   * the fold. Default: every failure is a fault.
   */
  readonly isDeterministicCode?: (code: string) => boolean
  /** Side module builds kept beyond one run (`ProgramBuilds`): a continuation's `dlopen` takes one instead of compiling. */
  readonly builds?: ProgramBuilds
  /**
   * The signal that may abort what the fold of `factId` runs here: a write this device prepares
   * (`submit` with a `signal`). A one-shot run asked for with one runs on `runLane`, which stops it
   * at once on abort; the fold then fails with the signal's reason and learns nothing.
   */
  readonly abortFor?: (factId: string | undefined) => AbortSignal | undefined
  readonly runLane?: WasiRunLane
  /**
   * `trust` only: leave a derivation nobody has claimed unexecuted for now, for the facts `applies`
   * picks (another device's), for `forMs` from when this replica first asked. `resolve` interrupts
   * the fold before that fact meanwhile (`FoldInterruptedError`, `derivation-pending`): the guest
   * never sees it, and the fold goes on from that fact once the answer is known (`forgetPending` on
   * a claim, `resolvePending`) or the time passed. Never a continuation.
   */
  readonly defer?: {
    readonly forMs: number
    readonly now: () => number
    readonly applies: (factId: string | undefined) => boolean
  }
}

/** A request left unexecuted until it is claimed or needed (`DerivationTableOptions.defer`). */
interface PendingRequest {
  readonly d: DerivationDescriptor
  readonly request: DeriveRequest
  readonly keys: DeriveKeys
  readonly view: DeriveView | undefined
  /** The fact whose fold asked for it: a fold that resolves it goes again from there. */
  readonly factId: string | undefined
}

/**
 * How the answers a table holds were obtained: what an application shows as the topic's attestation
 * state ("signed, not replayed") and what a budget test counts.
 */
export interface DerivationAttestation {
  /** Answers run here (not counting claimed answers later run to check them). */
  readonly executed: number
  /** Answers taken from eligible claims and not run here. */
  readonly claimed: number
  /** Answers taken from a process proof. */
  readonly proven: number
  /** Claimed answers run here that matched their claim. */
  readonly verified: number
  /** Claimed answers run here that contradicted their claim. */
  readonly overturned: number
  /** Steps folded unanswered: no claim yet, and nobody here needed them yet. */
  readonly pending: number
  /** The signers of the claimed answers not run here. */
  readonly claimers: readonly string[]
}

export type DerivationDescriptor = MachineDescriptor | WasiProcessDescriptor | WasiProcV3Descriptor | ContinuationDescriptor

/**
 * Whether `job` must run on this thread for its jet: `registry` would answer it with a live jet
 * (`JetRegistry.resolve`'s rule: the exact profile entry, else the profile-free one, and none if that
 * is quarantined; no hit counted) that the sandbox's workers cannot run (no worker-safe entry, or a
 * worker could not build it). Only `wasi-proc-v3` runs take jets; an audit-mode run never does.
 */
function jetStaysHere(job: DerivationJob, registry: JetRegistry | undefined, runsOnWorkers: (jet: ChronologJet) => boolean): boolean {
  if (registry === undefined || job.kind !== 'wasi-proc-v3' || job.auditMode === true) return false
  const programHash = parseCasRef(job.descriptor.program)
  const profileId = WASI_PROC_V3_PROFILE as ExecutionProfileId
  const jets = registry.list().filter(j => j.programHash === programHash)
  const jet = jets.find(j => j.profileId === profileId) ?? jets.find(j => j.profileId === undefined)
  return jet !== undefined && !registry.isQuarantined(jet.jetId) && !runsOnWorkers(jet)
}

/** How many contexts' answers of one derivation a table keeps for `#sameRun`. */
const SAME_RUN_KEPT = 4
/** Runs of one request while its store keeps losing content (`#stored`). */
const MAX_STORE_ATTEMPTS = 4

function doesQueryLog(d: DerivationDescriptor): boolean {
  return (d.profile === MACHINE_PROFILE || d.profile === WASI_PROC_V3_PROFILE) && d.queriesLog === true
}

/** A `wasi-proc-v3` run from start to end, as opposed to a step of a resident process. */
function isOneShot(d: DerivationDescriptor, request: DeriveRequest): boolean {
  return d.profile === WASI_PROC_V3_PROFILE && !isWasiQuantum(request.inputs)
}

function descriptorLimits(d: DerivationDescriptor) {
  return { profile: d.profile, maxMemoryBytes: d.profile === MACHINE_PROFILE ? d.maxRamBytes : d.maxMemoryBytes, maxFuel: d.maxFuel }
}

function queryPrograms(view: DeriveView): string {
  // Maps are rebuilt for each invocation. Key just the programs, never the (large) topic states.
  return JSON.stringify([view.imports, view.topicBindings])
}

function claimKey(keys: DeriveKeys, readsRoot: string, outputRoot: string): string {
  return `${keys.execKey}:${readsRoot}:${outputRoot}`
}

const CAS_REF = /^cas:sha256-([0-9a-f]{64})$/u
/** Drive tree levels a run's prefetch fetches to find the files an earlier answer read (`prefetchRun`). */
const RUN_PREFETCH_DRIVE_LEVELS = 8
const HOST_SPECIFIER = 'chronolog/machine-host'
/** Roots and working-set nodes a table remembers for prefetching machine resumes (each map, oldest dropped first). */
const HOT_PAGES_ROOTS = 256
/** Working-set nodes read before one machine run, and the largest one read. */
const HOT_PAGES_NODES_PER_RUN = 4
const HOT_PAGES_NODE_BYTES = 64 * 1024

function remember<K, V>(map: Map<K, V>, key: K, value: V): void {
  map.delete(key)
  map.set(key, value)
  if (map.size > HOT_PAGES_ROOTS) map.delete(map.keys().next().value as K)
}
// A request context is bounded independently. Its recorded read-set adds exactly one
// object, one depth level and twelve JSON bytes ({"context":...}).
const READ_SET_LIMITS = WASI_PROC_V3_READ_SET_LIMITS

/**
 * The host of `chronolog:derive` for a binding: answers requests from what it knows, and learns
 * what it does not (`resolve`) from eligible claims valid for the request's context, or by running
 * the descriptor. Answers are kept per (derivation, context), so a fold that re-runs a reducer, or a
 * later part of the same fact asking the same question, gets the same answer without new work.
 */
/**
 * Errors of a private content read or seal that come from this device rather than from the
 * reference or bytes the guest named: an epoch key it does not hold (yet), a session that is no
 * reader or is closing, an aborted read. Any other error is the same on every replica.
 */
const DEVICE_CONTENT_ERRORS = new Set(['CONTENT_KEY_MISSING', 'CONTENT_READER_REQUIRED', 'CONTENT_CLOSED'])
/** Of those, the ones that wait for access (an epoch key another member shares): `key-missing`. */
const KEY_CONTENT_ERRORS = new Set(['CONTENT_KEY_MISSING', 'CONTENT_READER_REQUIRED'])

/**
 * A device fault of a `$content` bridge call stops the fold before its fact; anything else answers
 * null. A missing key is `key-missing` (naming the group and epoch when known), so the page shows
 * it as waiting for access rather than as a fault.
 */
function contentFault(error: unknown, action: 'get' | 'seal', group: string, epoch: unknown): null {
  if (error instanceof FoldInterruptedError) throw error
  const code = error instanceof Error ? ((error as { code?: unknown }).code ?? error.message) : undefined
  if (error instanceof Error && (error.name === 'AbortError' || (typeof code === 'string' && DEVICE_CONTENT_ERRORS.has(code)))) {
    const codeStr = typeof code === 'string' ? code : error.name
    const detail = `PRIVATE_CONTENT_${action.toUpperCase()}:${codeStr}`
    if (typeof code === 'string' && KEY_CONTENT_ERRORS.has(code)) {
      const key = Number.isSafeInteger(epoch) ? { key: { group, epoch: epoch as number } } : {}
      throw new FoldInterruptedError({ reason: 'key-missing', ...key, detail, cause: error })
    }
    throw new FoldInterruptedError({ reason: 'host-fault', detail, cause: error })
  }
  return null
}

export class DerivationTable implements DeriveHost {
  readonly #options: DerivationTableOptions
  readonly #descriptors = new Map<string, DerivationDescriptor>()
  readonly #answers = new Map<string, DerivationAnswer>()
  /** Answers run here by derivation hash, newest last (`SAME_RUN_KEPT` each): `#sameRun` looks there. */
  readonly #byDerivation = new Map<string, DerivationAnswer[]>()
  /** Read sets asked for (`DeriveRequest.reads`), per answer: made once, from the answer and its request. */
  readonly #readSets = new WeakMap<DerivationAnswer, DeriveReadSet | null>()
  readonly #continuationRunners = new Map<string, ContinuationRunner>()
  readonly #pendingContinuations = new Map<string, Promise<void>>()
  readonly #executedSteps = new Set<string>()
  /** Query answers are valid for a topics snapshot and the programs answering its queries. */
  readonly #validIn = new Map<string, WeakMap<object, string>>()
  /** A newer view may displace a claim that already contributed to a provisional fold. */
  readonly #displaced = new Set<DerivationAnswer>()
  readonly #disproved = new Set<string>()
  /** Execution keys whose claimed answer this replica ran and confirmed. */
  readonly #verified = new Set<string>()
  #overturned = 0
  /** Requests whose claimed answer running them here contradicted. */
  readonly #overturnedKeys = new Set<string>()
  /** Requests left unexecuted for now, by execution key, and when this replica first asked each. */
  readonly #pending = new Map<string, PendingRequest>()
  /** Descriptors this table fetched alone, and those whose named nodes `fetchProgram` then fetched. */
  readonly #descriptorAlone = new Set<string>()
  readonly #programFetched = new Set<string>()
  readonly #firstAsked = new Map<string, number>()
  /**
   * The pinned process-proof verifier behind `chronolog_proc.zk_verify` in the `wasi-proc-v3`
   * runs this table executes (`processProofs`). Without it a run that calls `zk_verify` faults:
   * this replica cannot answer it, rather than answering differently.
   */
  readonly #zkVerifier: (() => Promise<WasiProcessVerifierSource>) | undefined
  #verifierLoad: Promise<Uint8Array> | undefined
  /**
   * Machine resumes (docs/LAZY_MEMORY.md, D): RAM roots with the pages a run touched there, the
   * working-set node a claimed answer's claim named for each root its output names, the nodes read,
   * and the roots this replica holds the touched pages of (it ran from or to them, or prefetched them).
   */
  readonly #hotPages = new Map<string, readonly number[]>()
  readonly #hintRefs = new Map<string, string>()
  readonly #hintsRead = new Map<string, true>()
  readonly #pagesHeld = new Map<string, true>()

  constructor(options: DerivationTableOptions) {
    if (options.policy.mode !== 'execute' && !(Number.isSafeInteger(options.policy.threshold) && options.policy.threshold >= 1)) {
      throw new Error('DERIVE_POLICY_THRESHOLD_INVALID')
    }
    // Capture consent before the first asynchronous read, including the policy and grants.
    const policy = options.policy.mode === 'execute' ? { mode: 'execute' as const } :
      { ...options.policy, trustedSigners: options.policy.trustedSigners === '*' ? '*' as const : new Set(options.policy.trustedSigners) }
    const { continuationRunners, ...rest } = options
    const limit = rest.maxContinuationReplaySteps
    if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 0 || limit >= MAX_CONTINUATION_STEPS_PER_CALL)) {
      throw new Error('CONTINUATION_REPLAY_BUDGET_INVALID')
    }
    if (continuationRunners !== undefined) {
      for (const key of Reflect.ownKeys(continuationRunners)) {
        const slot = Object.getOwnPropertyDescriptor(continuationRunners, key)
        if (typeof key !== 'string' || !CAS_REF.test(key) || slot?.enumerable !== true || typeof slot.value !== 'function') {
          throw new Error('CONTINUATION_RUNNER_INVALID')
        }
        this.#continuationRunners.set(key, slot.value as ContinuationRunner)
      }
    }
    this.#options = { ...rest, allowed: new Set(options.allowed), policy, partition: options.partition ?? 'public' }
    const { verifierWasm, loadVerifier, precompiledModules } = options.processProofs ?? {}
    this.#zkVerifier = verifierWasm === undefined && loadVerifier === undefined && precompiledModules === undefined ? undefined : async () => {
      const wasm = verifierWasm ?? (loadVerifier === undefined ? undefined : await this.#loadVerifier(loadVerifier))
      return { ...(wasm === undefined ? {} : { verifierWasm: wasm }), ...(precompiledModules === undefined ? {} : { precompiledModules }) }
    }
  }

  /** The verifier's bytes from `processProofs.loadVerifier`, read once (a failed read is not kept). */
  #loadVerifier(load: () => Promise<Uint8Array>): Promise<Uint8Array> {
    if (this.#verifierLoad !== undefined) return this.#verifierLoad
    const pending = this.#verifierLoad = load()
    pending.catch(() => { if (this.#verifierLoad === pending) this.#verifierLoad = undefined })
    return pending
  }

  /** `processProofs` with the verifier's bytes loaded, for adopting a proof. */
  async #proofOptions(): Promise<WasiProcessProofOptions | undefined> {
    const o = this.#options.processProofs
    if (o?.loadVerifier === undefined || o.verifierWasm !== undefined) return o
    return { ...o, verifierWasm: await this.#loadVerifier(o.loadVerifier) }
  }

  /** Actual content store and partition used for every descriptor, execution and claimed read. */
  get cas(): ContentAddressedStore { return this.#options.cas }
  get partition(): CasPartition { return this.#options.partition ?? 'public' }
  /** Flow-rule read partition: private domains read public assets (programs, images, packages) and private state. */
  get #readPartition(): CasPartition | 'any' { return this.partition === 'public' ? 'public' : 'any' }
  get logId(): string | null { return this.#options.logId ?? null }
  /**
   * The executor's memo scope. A private group id (`'default'`) names no log, and a pure run's
   * output can stand for private content (packages, sealed bytes) reachable only through this
   * log's grants: a hit from another log's run would bypass them.
   */
  get #memoScope(): string | undefined {
    const scope = this.#options.memoScope
    if (scope === undefined || this.partition === 'public') return scope
    return `${this.logId ?? ''}/${scope}`
  }

  /** The granted refs whose content is no descriptor in any version (`parseDescriptor`). */
  readonly #noDescriptors = new Set<string>()

  #refusal(request: DeriveRequest): DeriveRefusal | null {
    if (this.#options.refuse !== undefined) return { error: this.#options.refuse }
    if (!this.#options.allowed.has(request.fn)) return { error: 'DERIVE_FN_NOT_GRANTED' }
    if (this.#noDescriptors.has(request.fn)) return { error: 'DERIVE_DESCRIPTOR_INVALID' }
    return null
  }

  readonly #keyMemo = new DeriveKeyMemo()
  #keys(request: DeriveRequest, d: DerivationDescriptor): DeriveKeys {
    return this.#keyMemo.keys(request, descriptorLimits(d))
  }

  #eligibleClaimOutputs(drvHash: string, profile: DerivationAnswer['profile'], policy: ClaimPolicy): Map<string, Map<string, Set<string>>> {
    const bySigner = new Map<string, Map<string, Set<string>>>()
    for (const c of this.#options.claims?.(drvHash) ?? []) {
      if (c.runtime !== profile || (policy.trustedSigners !== '*' && !policy.trustedSigners.has(c.signerHex)) || c.readsRoot === null) continue
      let runs = bySigner.get(c.signerHex)
      if (runs === undefined) bySigner.set(c.signerHex, runs = new Map<string, Set<string>>())
      let outs = runs.get(c.readsRoot)
      if (outs === undefined) runs.set(c.readsRoot, outs = new Set())
      outs.add(c.outputRoot)
    }
    return bySigner
  }

  /** A cached claim carries no authority: bans, withdrawals or policy cuts can change its quorum. */
  #hasCurrentClaimQuorum(answer: DerivationAnswer): boolean {
    const policy = this.#options.policy
    if (policy.mode === 'execute') return false
    const eligible = this.#eligibleClaimOutputs(answer.keys.drvHash, answer.profile, policy)
    let votes = 0
    for (const signer of answer.claimers) {
      const outputs = eligible.get(signer)?.get(answer.readsRoot)
      if (outputs?.size === 1 && outputs.has(answer.outputRoot) && ++votes >= policy.threshold) return true
    }
    return false
  }

  /**
   * The output this replica knows for the request. For a descriptor that queries the log, only an
   * answer checked valid in this view: the same request in another view (the log moved on, a fold
   * of another order) is checked again (`resolve`) before it is used.
   */
  answer(request: DeriveRequest, viewOrFactId?: DeriveView | string, factId?: string): DeriveAnswer | DeriveRefusal | undefined {
    const refusal = this.#refusal(request)
    if (refusal !== null) return refusal
    const d = this.#descriptors.get(request.fn)
    if (d === undefined) return undefined
    if (d.profile === CONTINUATION_PROFILE && this.partition !== 'public') {
      return { error: "DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: continuation chains aren't available in private domains" }
    }
    const execKey = this.#keys(request, d).execKey
    const a = this.#answers.get(execKey)
    if (a === undefined || (a.basis === 'claimed' && !this.#hasCurrentClaimQuorum(a)) || this.#disprovedSince(a)) return undefined
    const view = typeof viewOrFactId === 'string' ? undefined : viewOrFactId
    if (doesQueryLog(d) && (view === undefined || this.#validIn.get(execKey)?.get(view.topics) !== queryPrograms(view))) return undefined
    // A read set not made yet: `resolve` makes it
    const reads = request.reads === true ? this.#readSets.get(a) : null
    if (reads === undefined) return undefined
    this.#options.onUse?.(a, typeof viewOrFactId === 'string' ? viewOrFactId : factId)
    return request.reads === true ? { output: a.output, reads } : { output: a.output }
  }

  /** Make the read set of the answer to `request` (`DeriveReadSet`), once. */
  async #describeReads(request: DeriveRequest): Promise<void> {
    const d = await this.#descriptor(request.fn)
    const a = this.#answers.get(this.#keys(request, d).execKey)
    if (a === undefined || this.#readSets.has(a)) return
    // A reducer can keep this in its state, so of a refusal it is told what Chronolog 0.3.5 told it:
    // nothing it read, except of a run whose output was too large
    const unread = isOneShot(d, request) && isWasiProcV3Refusal(a.output) && (a.output as { rejected: string }).rejected !== 'wasi:output_too_large'
    const reads = d.profile !== WASI_PROC_V3_PROFILE ? null
      : unread ? { entries: {}, pure: false }
        : await describeWasiProcV3Reads(this.#options.cas, this.#readPartition, request.context, a.reads)
    this.#readSets.set(a, reads)
  }

  /** A claimed answer disproved after it was taken, as by a sibling over the same store (`isDisproved`). */
  #disprovedSince(a: DerivationAnswer): boolean {
    return a.basis === 'claimed' && this.#options.isDisproved?.(claimKey(a.keys, a.readsRoot, a.outputRoot)) === true
  }

  /** What this replica knows of a request: its output, how it knows it, and the claim key. */
  known(request: DeriveRequest): DerivationAnswer | undefined {
    const d = this.#descriptors.get(request.fn)
    return d === undefined ? undefined : this.#answers.get(this.#keys(request, d).execKey)
  }

  /** The derivation record a claim for `request` names (its hash is the claim's `derivationHash`). */
  async record(request: DeriveRequest): Promise<ReturnType<typeof deriveRecord>> {
    const d = await this.#descriptor(request.fn)
    return deriveRecord(request, descriptorLimits(d))
  }

  async #descriptor(fn: string): Promise<DerivationDescriptor> {
    let d = this.#descriptors.get(fn)
    if (d === undefined) {
      const hash = CAS_REF.exec(fn)?.[1]
      if (hash === undefined) throw new Error('DERIVE_DESCRIPTOR_REF_INVALID')
      const readPart = this.#readPartition
      let node = await this.#options.cas.get(hash, readPart)
      // The descriptor alone: a replica that takes a claim never needs the program it names, so
      // fetch the node by itself before the fold's fault path would fetch all it links. A replica
      // that executes runs the program anyway: the fault path fetches it with the descriptor.
      if (node === null && this.#options.policy.mode !== 'execute' && this.#options.fetchClaimNodes !== undefined) {
        await this.#options.fetchClaimNodes([hash]).catch(() => {})
        node = await this.#options.cas.get(hash, readPart)
        if (node !== null) this.#descriptorAlone.add(fn)
      }
      if (node === null) throw new MissingDependencyError(hash, 'cas')
      const raw = parseDescriptor(node.bytes)
      if (raw === null) {
        this.#noDescriptors.add(fn)
        throw new NoDescriptorError(fn)
      }
      if (raw.profile === 'wasi-proc-v1') throw new Error('DERIVE_RUNTIME_UNAVAILABLE:wasi-proc-v1')
      if (raw.profile === CONTINUATION_PROFILE) d = await readContinuationDescriptor(this.#options.cas, fn, 'public')
      else if (raw.profile === WASI_PROC_V3_PROFILE) d = await readWasiProcV3Descriptor(this.#options.cas, fn, readPart)
      else if (raw.profile === WASI_PROCESS_PROFILE) d = await readWasiProcessDescriptor(this.#options.cas, fn, readPart)
      else d = await readMachineDescriptor(this.#options.cas, fn, readPart)
      this.#descriptors.set(fn, d)
    }
    return d
  }

  #capture(request: DeriveRequest): DeriveRequest {
    // Never let a changed caller object redirect a pending descriptor read to a different
    // runner or change the cut after its derivation key has been computed.
    const { fn, inputs, context } = request
    if (!this.#continuationRunners.has(fn)) return { fn, inputs, context }
    const snapshot = JSON.parse(canonicalJson(inputs), (_key, value: JsonValue) =>
      value !== null && typeof value === 'object' ? Object.freeze(value) : value) as JsonValue
    return Object.freeze({ fn, inputs: snapshot, context })
  }

  /** `run`: how the runs it starts are scheduled (the asking call's priority; whether it waits on them). */
  async resolve(request: DeriveRequest, view?: DeriveView, factId?: string, run?: DeriveScheduling): Promise<void> {
    if (this.#refusal(request) !== null) return
    try {
      await this.#resolve(this.#capture(request), view, factId, run)
      if (request.reads === true) await this.#describeReads(request)
    } catch (error) {
      // Known now: `answer` refuses the request
      if (!(error instanceof NoDescriptorError)) throw error
    }
  }

  /** Whether the request under `execKey`, asked for while folding `factId`, stays unexecuted for now. */
  #defers(execKey: string, factId: string | undefined): boolean {
    const defer = this.#options.defer
    if (defer === undefined || this.#options.policy.mode !== 'trust' || !defer.applies(factId)) return false
    const since = this.#firstAsked.get(execKey)
    return since === undefined ? defer.forMs > 0 : defer.now() - since < defer.forMs
  }

  // A bounded index into this table's own answers, never another replica's claims.
  readonly #quanta = new Map<string, { answer: DerivationAnswer; observed: NonNullable<DerivationJobResult['observed']> }>()
  /** Deduplicate concurrent in-flight resolutions of the exact same `(execKey, view)` pair. */
  readonly #inFlight = new Map<string, Promise<void>>()

  async #resolve(request: DeriveRequest, view?: DeriveView, factId?: string, run?: DeriveScheduling): Promise<void> {
    if (this.#refusal(request) !== null) return
    const d = await this.#descriptor(request.fn)
    if (d.profile === CONTINUATION_PROFILE && this.partition !== 'public') return
    const keys = this.#keys(request, d)
    if (!doesQueryLog(d) && this.#options.abortFor?.(factId) === undefined && !this.#defers(keys.execKey, factId)) {
      const existing = this.#inFlight.get(keys.execKey)
      if (existing !== undefined) {
        try { await existing } catch (err) {
          // It stopped for the facts before its own (`beforeWork`), which says nothing of this one's
          if (!(err instanceof FoldInterruptedError) || err.reason !== 'fact-unfinished') throw err
          await this.#resolve(request, view, factId, run)
        }
        return
      }
      const p = this.#resolveUncached(d, keys, request, view, factId, run)
      this.#inFlight.set(keys.execKey, p)
      try { await p } finally { if (this.#inFlight.get(keys.execKey) === p) this.#inFlight.delete(keys.execKey) }
      return
    }
    await this.#resolveUncached(d, keys, request, view, factId, run)
  }

  async #resolveUncached(d: DerivationDescriptor, keys: DeriveKeys, request: DeriveRequest, view?: DeriveView, factId?: string, run?: DeriveScheduling): Promise<void> {
    for (;;) {
      const known = this.#answers.get(keys.execKey)
      if (known === undefined) break
      // A claim disproved since it was taken (by a sibling over the same store): never used again
      if (this.#disprovedSince(known)) {
        this.#answers.delete(keys.execKey)
        this.#validIn.delete(keys.execKey)
        break
      }
      if (known.basis === 'claimed' && !this.#hasCurrentClaimQuorum(known)) {
        // Future uses need a fresh decision; already folded results remain eligible for
        // independent checking by verifyClaimed(), not an automatic policy-driven rewind.
        this.#displaced.add(known)
        this.#answers.delete(keys.execKey)
        this.#validIn.delete(keys.execKey)
        break
      }
      if (!doesQueryLog(d)) return
      if (view === undefined) throw new Error('DERIVE_VIEW_REQUIRED')
      const programs = queryPrograms(view)
      if (this.#validIn.get(keys.execKey)?.get(view.topics) === programs) return
      const valid = await this.#holds(d, request, known, view, run)
      // A concurrent fold may have installed another answer while the query was running.
      if (this.#answers.get(keys.execKey) !== known) continue
      if (valid) {
        this.#validIn.get(keys.execKey)!.set(view.topics, programs)
        return
      }
      // What it queried answers differently here: it is another run
      if (known.basis === 'claimed') this.#displaced.add(known)
      this.#answers.delete(keys.execKey)
      this.#validIn.delete(keys.execKey)
      break
    }
    // The same run in another context (docs/PARALLEL_FOLDS.md): a run is its derivation and its
    // read set, as claims name it, so an earlier answer of this derivation whose reads hold here is
    // this request's answer. A write folded again after unrelated drive writes, a stale parallel
    // trial's rerun, and a submit after its simulation run the program once.
    const same = await this.#sameRun(d, request, keys, view, run)
    if (same !== null) {
      this.#learn(same)
      return
    }
    const recorded = this.#options.recorded?.(keys.execKey)
    if (recorded !== undefined && recorded.basis !== 'claimed' && recorded.keys.drvHash === keys.drvHash &&
        (!doesQueryLog(d) || await this.#holds(d, request, recorded, view))) {
      this.#learn(doesQueryLog(d) ? { ...recorded, view } : recorded)
      return
    }
    const policy = this.#options.policy
    if (d.profile === WASI_PROC_V3_PROFILE && this.#options.proofs !== undefined) {
      const proven = await this.#fromProofs(d, request, keys, view, run)
      if (proven !== null) {
        this.#learn(proven)
        return
      }
    }
    if (d.profile === CONTINUATION_PROFILE) {
      if (policy.mode === 'claims-only') throw new FoldInterruptedError({
        reason: 'host-fault', detail: `CONTINUATION_EXECUTION_REQUIRED:${keys.drvHash}`,
      })
      // Concurrent folds may request the same expensive recovery. Share only
      // within this table's consent and exact cut; a failed attempt is retryable.
      const pending = this.#pendingContinuations.get(keys.execKey)
      if (pending !== undefined) return pending
      const execution = this.#executed(d, request, keys, undefined, undefined, undefined, run).then(answer => this.#learn(answer))
      this.#pendingContinuations.set(keys.execKey, execution)
      try { await execution } finally { this.#pendingContinuations.delete(keys.execKey) }
      return
    } else if (policy.mode !== 'execute') {
      const taken = await this.#fromClaims(d, request, keys, policy, view, run)
      if (taken !== null && taken !== 'disputed') {
        this.#pending.delete(keys.execKey)
        this.#learn(taken)
        return
      }
      // Its author claimed it at its turn: turned down here, it is for a state still to come
      if (taken === null && this.#eligibleClaimOutputs(keys.drvHash, d.profile, policy).size > 0) run?.beforeWork?.(true)
      if (policy.mode === 'claims-only') {
        throw new FoldInterruptedError({
          reason: 'host-fault',
          detail: `${taken === 'disputed' ? 'DERIVATION_DISPUTED' : 'DERIVATION_AWAITING_ATTESTATION'}:${keys.drvHash}`,
        })
      }
      // Nobody claimed it yet: another device's step folds unexecuted, pending, until it is
      // claimed or needed here. A dispute runs at once.
      if (taken === null && this.#defers(keys.execKey, factId)) {
        if (!this.#firstAsked.has(keys.execKey)) this.#firstAsked.set(keys.execKey, this.#options.defer!.now())
        if (!this.#pending.has(keys.execKey)) this.#options.onPending?.(keys.drvHash)
        this.#pending.set(keys.execKey, { d, request, keys, view, factId })
        throw new FoldInterruptedError({ reason: 'derivation-pending', derivation: keys.drvHash })
      }
    }
    this.#pending.delete(keys.execKey)
    const signal = this.#options.abortFor?.(factId)
    const candidate = d.profile === WASI_PROC_V3_PROFILE && isWasiQuantum(request.inputs) &&
      (this.#options.sandbox as { auditMode?: boolean }).auditMode !== true ? quantumCandidate(request, keys) : null
    if (candidate !== null) {
      const match = this.#quanta.get(candidate.key)
      if (match !== undefined && this.#answers.get(match.answer.keys.execKey) === match.answer) {
        const { answer, observed } = match
        const original = answer.request.inputs as Record<string, JsonValue>
        if ((observed.time === false || original.timeMs === candidate.timeMs) &&
            (observed.intent === false || original.intentId === candidate.intentId)) {
          signal?.throwIfAborted()
          this.#learn({ ...answer, request, keys, ...(doesQueryLog(d) ? { view } : {}) })
          return
        }
      }
    }
    const answer = await this.#executed(d, request, keys, view, undefined, signal, run, factId)
    this.#learn(answer)
    const observed = this.#observed.get(answer)
    if (candidate !== null && observed !== undefined) remember(this.#quanta, candidate.key, { answer, observed })
  }

  /** Whether this replica folded a step it left unexecuted and nobody has claimed (`defer`). */
  get hasPending(): boolean {
    return this.#pending.size > 0
  }

  /** The derivation hashes of the steps pending here: all of them, or (`due`) those whose time passed. */
  pending(due = false): readonly string[] {
    const defer = this.#options.defer
    const out = new Set<string>()
    for (const [execKey, p] of this.#pending) {
      if (!due || (defer !== undefined && defer.now() - (this.#firstAsked.get(execKey) ?? 0) >= defer.forMs)) out.add(p.keys.drvHash)
    }
    return [...out].sort()
  }

  /**
   * A claim for `drvHash` arrived: its pending requests are asked again at the next fold (which
   * takes the claim when it is eligible). Returns the facts whose folds left them pending: the fold
   * goes again from the earliest.
   */
  forgetPending(drvHash: string): readonly string[] {
    const facts: string[] = []
    for (const [execKey, p] of this.#pending) {
      if (p.keys.drvHash !== drvHash) continue
      this.#pending.delete(execKey)
      if (p.factId !== undefined) facts.push(p.factId)
    }
    return facts
  }

  /**
   * Resolve pending steps now (all, or those of `drvHashes`): from an eligible claim, else by running
   * them here. Returns the facts whose folds left them pending: the fold goes again from the earliest.
   */
  async resolvePending(drvHashes?: Iterable<string>): Promise<readonly string[]> {
    const wanted = drvHashes === undefined ? null : new Set(drvHashes)
    const items = [...this.#pending].filter(([execKey, p]) =>
      (wanted === null || wanted.has(p.keys.drvHash)) && this.#pending.get(execKey) === p)
    const facts: string[] = []
    // Resolve up to 4 independent pending derivations concurrently
    const CONCURRENCY = 4
    let firstError: unknown = null
    let hasError = false
    for (let i = 0; i < items.length; i += CONCURRENCY) {
      const batch = items.slice(i, i + CONCURRENCY)
      const results = await Promise.allSettled(batch.map(async ([execKey, p]) => {
        if (this.#pending.get(execKey) !== p) return null
        const policy = this.#options.policy
        const taken = policy.mode === 'execute' ? null : await this.#fromClaims(p.d, p.request, p.keys, policy, p.view)
        this.#pending.delete(execKey)
        try {
          this.#learn(taken !== null && taken !== 'disputed' ? taken : await this.#executed(p.d, p.request, p.keys, p.view))
        } catch (err) {
          // Still pending if the run stops (for content it reaches for): it is asked again
          if (!this.#pending.has(execKey) && this.#answers.get(execKey) === undefined) this.#pending.set(execKey, p)
          throw err
        }
        return p.factId ?? null
      }))
      for (const r of results) {
        if (r.status === 'fulfilled') {
          if (r.value !== null) facts.push(r.value)
        } else if (!hasError) {
          hasError = true
          firstError = r.reason
        }
      }
      if (hasError) throw firstError
    }
    return facts
  }

  /** The first proof of this run that binds to the request and reads validly in its context. */
  async #fromProofs(d: WasiProcV3Descriptor, request: DeriveRequest, keys: DeriveKeys, view?: DeriveView, run?: DeriveScheduling): Promise<DerivationAnswer | null> {
    if (isWasiQuantum(request.inputs)) return null
    const partition = this.partition
    const readPart = this.#readPartition
    const proofs = this.#options.proofs!(keys.drvHash)
    if (proofs.length > 0) await this.#fetchImage(d)
    for (const proof of proofs) {
      try {
        const adopted = await adoptWasiProcessProof(this.#options.cas, readPart, d, request.inputs, proof, await this.#proofOptions())
        if (!(await this.#valid(d, request, adopted.observed as unknown as JsonValue, view, run))) throw new Error('WASI_PROCESS_READS_STALE')
        const store = (v: JsonValue, reads = false) => this.#options.cas.put(utf8(canonicalJson(v, reads ? READ_SET_LIMITS : undefined)), contentResourceHashes([v]), partition)
        const reads = storedWasiProcV3Reads(adopted.reads as unknown as JsonValue, request.context)
        return {
          profile: d.profile, request, keys, output: adopted.output,
          outputRoot: `cas:sha256-${await store(adopted.output)}`,
          readsRoot: `cas:sha256-${await store(reads, true)}`,
          basis: 'proven', claimers: [], reads, proofRef: proof.proof.receiptRef,
          ...(doesQueryLog(d) ? { view } : {}),
        }
      } catch (error) {
        this.#options.onProofRejected?.(keys.drvHash, error)
      }
    }
    return null
  }

  readonly #observed = new WeakMap<DerivationAnswer, NonNullable<DerivationJobResult['observed']>>()

  async #executed(d: DerivationDescriptor, request: DeriveRequest, keys: DeriveKeys,
    view?: DeriveView, maxReplaySteps = this.#options.maxContinuationReplaySteps ?? 0, signal?: AbortSignal, scheduling?: DeriveScheduling, factId?: string): Promise<DerivationAnswer> {
    // What the run reads at once comes before its first attempt, all of it in parallel
    await Promise.all([
      this.#fetchImage(d),
      d.profile === WASI_PROC_V3_PROFILE && this.#options.prefetchRun !== undefined ? Promise.resolve() : this.#prefetchProgram(request.fn),
      this.#prefetchRun(d, request),
    ])
    const partition = this.#options.partition ?? 'public'
    const { run, outputBytes, readsBytes, outputLinks, outputRoot, readsRoot } = await this.#stored(partition, async () => {
      const ran = await this.#execute(d, request, maxReplaySteps, view, signal, scheduling, factId)
      signal?.throwIfAborted()
      return ran
    })
    // On private domains, seal output & reads JSON as private content when all linked CAS refs are
    // already publicly retrievable (e.g. ciphertext manifests or none) so peers with `derive: 'submitters'`
    // can adopt the encrypted claim without re-executing locally.
    let outputContentRef: JsonValue | undefined
    let readsContentRef: JsonValue | undefined
    if (partition !== 'public' && this.#options.privateContent?.seal !== undefined) {
      let selfContained = true
      for (const h of outputLinks) {
        if ((await this.#options.cas.get(h, 'public')) === null) { selfContained = false; break }
      }
      if (selfContained) {
        const epoch = this.#options.epochForFact?.(factId)
        const [sealedOut, sealedReads] = await Promise.all([
          this.#options.privateContent.seal(outputBytes, 'application/json', epoch).catch(() => null),
          this.#options.privateContent.seal(readsBytes, 'application/json', epoch).catch(() => null),
        ])
        if (sealedOut !== null && sealedReads !== null) {
          outputContentRef = sealedOut
          readsContentRef = sealedReads
        }
      }
    }
    // What the run's machines touched: this replica holds those pages, and its claim names the node for others
    let hotPagesRef: string | undefined
    if (run.workingSets !== undefined && run.workingSets.length > 0) {
      for (const set of run.workingSets) for (const root of [set.from, ...set.to]) if (root !== null) remember(this.#pagesHeld, root, true)
      const bytes = encodeMachineHotPages(run.workingSets)
      if (bytes !== null) hotPagesRef = casRef(await this.#options.cas.put(bytes, [], partition))
    }
    const answer: DerivationAnswer = { profile: d.profile, request, keys, output: run.output, outputRoot, readsRoot, basis: 'executed', claimers: [],
      reads: run.reads, ...(doesQueryLog(d) ? { view } : {}), ...(hotPagesRef !== undefined ? { hotPagesRef } : {}),
      ...(outputContentRef !== undefined ? { outputContentRef } : {}),
      ...(readsContentRef !== undefined ? { readsContentRef } : {}) }
    if (run.observed !== undefined) this.#observed.set(answer, run.observed)
    if (d.profile !== CONTINUATION_PROFILE) return answer
    // A reducer can execute without a ContinuationChain. Persist the exact predecessor
    // before making it eligible for a later request, including after a failed write.
    const node = continuationStepNode(run.output as unknown as ContinuationOutput, answer)
    const continuationStepRef = casRef(await this.cas.put(node.bytes, node.links, partition))
    return { ...answer, continuationStepRef }
  }

  /**
   * What `execute` answers, its output and reads stored. A worker leaves out of its answer the nodes
   * it holds to be in this store, and a remembered run names nodes it stored before. Another tab may
   * have deleted them, and nobody else has them. Storing the output goes by the store's catalogue, so
   * by then this store has seen every deletion and has another identity: the run is asked for again,
   * under that one, and brings all of its content.
   */
  async #stored<R extends { readonly output: JsonValue; readonly reads: JsonValue }>(partition: CasPartition, execute: () => Promise<R>) {
    const cas = this.#options.cas
    for (let attempt = 1; attempt <= MAX_STORE_ATTEMPTS; attempt++) {
      const store = cas.readCacheIdentity
      const run = await execute()
      // Each node links the content it names (machine checkpoints, drive pages): a claim declares the
      // two roots, so whoever settles it holds, and every replica can fetch, all that its output names
      const outputBytes = utf8(canonicalJson(run.output))
      const readsBytes = utf8(canonicalJson(run.reads, READ_SET_LIMITS))
      const outputLinks = contentResourceHashes([run.output])
      const outputRoot = casRef(await cas.put(outputBytes, outputLinks, partition))
      const readsRoot = casRef(await cas.put(readsBytes, contentResourceHashes([run.reads]), partition))
      if (cas.readCacheIdentity === store) return { run, outputBytes, readsBytes, outputLinks, outputRoot, readsRoot }
      perfCount('derivation.content-deleted')
    }
    // This device's fault, not the run's outcome: the fold waits and tries again
    throw new FoldInterruptedError({ reason: 'host-fault', detail: 'DERIVATION_CONTENT_DELETED' })
  }

  /**
   * The image a `wasi-proc-v3` descriptor names, by itself: a fault on it would fetch it with all
   * it links (every package of the image). Best effort: a run still faults on it if it is absent.
   */
  async #fetchImage(d: DerivationDescriptor): Promise<void> {
    const fetch = this.#options.fetchClaimNodes
    if (fetch === undefined || d.profile !== WASI_PROC_V3_PROFILE || d.image === undefined) return
    const hash = parseCasRef(d.image)
    if ((await this.#options.cas.get(hash, this.#readPartition)) !== null) return
    await fetch([hash]).catch(() => {})
  }

  /**
   * Before a `wasi-proc-v3` run's first attempt, what it reads at once (`prefetchRun`): its
   * program with all it links, and the image node, then the packages' roots, alone, in parallel
   * with it; then the drive files the latest earlier answer of the descriptor read, with all they
   * link. Only nodes not held are asked for. Best effort and timing only: nothing here decides
   * what the run reads, and whatever did not come the run faults on.
   */
  async #prefetchRun(d: DerivationDescriptor, request: DeriveRequest): Promise<void> {
    const fetch = this.#options.prefetchRun
    if (fetch === undefined || d.profile !== WASI_PROC_V3_PROFILE) return
    const cas = this.#options.cas
    const partition = this.partition
    const readPart = this.#readPartition
    const unheld = async (hashes: Iterable<string>): Promise<string[]> => {
      const out: string[] = []
      for (const h of new Set(hashes)) if ((await cas.get(h, readPart)) === null) out.push(h)
      return out
    }
    const program = async (): Promise<void> => {
      const progHash = parseCasRef(d.program)
      const fetchBlob = this.#options.fetchBlob
      if (fetchBlob !== undefined) {
        let progNode = await cas.get(progHash, readPart)
        if (progNode === null) {
          await fetch([progHash], { links: false })
          progNode = await cas.get(progHash, readPart)
        }
        if (progNode !== null) {
          if (progNode.bytes[0] === 0x7b) {
            try {
              const parsed = JSON.parse(new TextDecoder().decode(progNode.bytes)) as { format?: unknown; entriesRef?: unknown }
              if (parsed.format === 'chronolog-wasm-continuation-program/v2' && typeof parsed.entriesRef === 'string' && CAS_REF.test(parsed.entriesRef)) {
                const entriesHash = parseCasRef(parsed.entriesRef)
                const [streamed] = await Promise.all([
                  warmWasiContinuationProgramFromStream(cas, d.program, fetchBlob, readPart).catch(() => null),
                  unheld([entriesHash]).then(wantEntries => wantEntries.length > 0 ? fetch(wantEntries) : undefined),
                ])
                if (streamed !== null) {
                  const sb = this.#options.sandbox as { readonly useWasmContinuation?: (moduleHash: string, module: WebAssembly.Module) => void }
                  sb.useWasmContinuation?.(streamed.moduleHash, streamed.module)
                  return
                }
              }
            } catch {
              // Fall back to chunked program links below.
            }
          }
          const wantLinks = await unheld(progNode.links)
          if (wantLinks.length > 0) await fetch(wantLinks)
          return
        }
      }
      const want = await unheld([progHash])
      if (want.length > 0) await fetch(want)
    }
    const roots = async (): Promise<void> => {
      if (d.image !== undefined) {
        const image = await unheld([parseCasRef(d.image)])
        if (image.length > 0) await fetch(image, { links: false })
      }
      const record = (v: JsonValue | undefined): Readonly<Record<string, JsonValue>> => v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Readonly<Record<string, JsonValue>> : {}
      const given = record(record(request.inputs).packages)
      const refs = [...Object.values(await wasiProcV3Packages(cas, d, readPart)), ...Object.values(given)]
      const want = await unheld(refs.filter((ref): ref is string => typeof ref === 'string' && CAS_REF.test(ref)).map(parseCasRef))
      if (want.length > 0) await fetch(want, { links: false })
    }
    // Private drive/file/checkpoint hashes live in sealed private CAS only — never ask the public host for them.
    if (partition !== 'public') {
      await Promise.all([program(), roots()].map(p => p.catch(() => {})))
      return
    }
    const files = async (): Promise<void> => {
      const earlier = this.#options.earlierAnswer?.(request.fn)
      if (earlier === undefined) return
      // The paths it read, in this run's drive as it is now: the drive's nodes on their way come
      // alone (the run looks the paths up through them too), one level at a time
      const describe = async (): Promise<DeriveReadSet | null> => {
        for (let level = 0; ; level++) {
          try {
            return await describeWasiProcV3Reads(cas, partition, request.context, earlier.reads)
          } catch (error) {
            if (!(error instanceof MissingDependencyError) || level >= RUN_PREFETCH_DRIVE_LEVELS) return null
            await fetch([error.hash], { links: false })
          }
        }
      }
      const now = await describe()
      const refs = Object.values(now?.entries ?? {}).flatMap(e => e?.kind === 'file' && e.contentRef !== null ? [e.contentRef] : [])
      const want = await unheld(refs.filter(ref => CAS_REF.test(ref)).map(parseCasRef))
      if (want.length > 0) await fetch(want)
    }
    const drive = async (): Promise<void> => {
      const treeRoot = wasiDriveRoot(request.context)
      if (treeRoot === null) return
      const inputRec = request.inputs !== null && typeof request.inputs === 'object' && !Array.isArray(request.inputs)
        ? request.inputs as Readonly<Record<string, JsonValue>> : {}
      const dirs: string[] = ['/']
      if (typeof inputRec.cwd === 'string') {
        const mapped = inputRec.cwd === '/mnt' ? '/' : inputRec.cwd.startsWith('/mnt/') ? inputRec.cwd.slice('/mnt'.length) : inputRec.cwd
        if (mapped.startsWith('/')) dirs.push(mapped)
      }
      await prefetchVfsDrive(cas, treeRoot, dirs, fetch, partition)
    }
    // Resuming a checkpointed quantum: fetch the checkpoint manifest, then its small metadata
    // roots (`stackRoot`, `wasiStateRoot`, `tmpRoot`, `linkRoot`) in one batch instead of 4-5
    // serial MissingDependencyError restarts. When the entire memory image is completely cold
    // locally (first resume on a replica with no cached root and no hot-pages advice yet), also
    // stream `memoryRoot` in parallel with `program()` so execution avoids 8 lazy restarts.
    const checkpoint = async (): Promise<void> => {
      if (!isWasiQuantum(request.inputs)) return
      const rawCkpt = (request.inputs as { readonly quantum: { readonly checkpointRoot?: unknown } }).quantum.checkpointRoot
      if (typeof rawCkpt !== 'string' || !CAS_REF.test(rawCkpt)) return
      const ckptHash = parseCasRef(rawCkpt)
      let ckptNode = await cas.get(ckptHash, partition)
      if (ckptNode === null) {
        await fetch([ckptHash], { links: false })
        ckptNode = await cas.get(ckptHash, partition)
      }
      if (ckptNode === null || ckptNode.bytes.byteLength > HOT_PAGES_NODE_BYTES * 16) return
      let parsed: {
        readonly format?: unknown
        readonly memoryRoot?: unknown
        readonly memoryBytes?: unknown
        readonly stackRoot?: unknown
        readonly wasiStateRoot?: unknown
        readonly tmpRoot?: unknown
        readonly linkRoot?: unknown
      }
      try {
        parsed = JSON.parse(new TextDecoder().decode(ckptNode.bytes)) as typeof parsed
      } catch {
        return
      }
      if (parsed.format !== WASM_MERKLE_CHECKPOINT_FORMAT && parsed.format !== WASM_LINKED_HOST_CHECKPOINT_FORMAT) return
      const metaRefs = [parsed.stackRoot, parsed.wasiStateRoot, parsed.tmpRoot, parsed.linkRoot]
        .filter((ref): ref is string => typeof ref === 'string' && CAS_REF.test(ref))
        .map(parseCasRef)
      const memHash = typeof parsed.memoryRoot === 'string' && CAS_REF.test(parsed.memoryRoot)
        ? parseCasRef(parsed.memoryRoot) : null
      const memBytes = typeof parsed.memoryBytes === 'number' && Number.isSafeInteger(parsed.memoryBytes) && parsed.memoryBytes >= 0
        ? parsed.memoryBytes : 0
      // Cold checkpoint resume: stream the whole verified MerklePageFile image via a single
      // edge-cached `GET /getBlob` request (~330 KiB structure nodes persisted to CAS for CoW
      // commits; flat image + leaf index shared in RAM with reducer-worker). Warm CoW deltas
      // (when this table already holds a prior memory image) use adaptive closure to fetch only
      // the few dirty branches, and fall back to adaptive closure if blob streaming is unavailable.
      const wantMem = memHash !== null && memBytes > 0 && memBytes <= 128 * 1024 * 1024
        && !this.#pagesHeld.has(memHash)
      const tasks: Promise<unknown>[] = []
      const wantMeta = await unheld(metaRefs)
      if (wantMeta.length > 0) tasks.push(fetch(wantMeta))
      if (wantMem) {
        const fetchBlob = this.#options.fetchBlob
        if (fetchBlob !== undefined && this.#pagesHeld.size === 0) {
          tasks.push((async () => {
            const streamed = await warmMerkleMemoryFromStream(
              cas,
              memHash,
              memBytes,
              fetchBlob,
              partition,
              { ...(this.#options.onHostHolds !== undefined ? { onHostHolds: this.#options.onHostHolds } : {}) },
            ).catch(() => null)
            if (streamed !== null) {
              const sb = this.#options.sandbox as {
                readonly useMerkleMemory?: (rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]) => void
              }
              sb.useMerkleMemory?.(streamed.rootHash, streamed.bytes, streamed.leafPages)
              remember(this.#pagesHeld, memHash, true)
              return
            }
            await fetch([memHash], { closure: 'adaptive' })
          })())
        } else {
          tasks.push(fetch([memHash], { closure: 'adaptive' }))
        }
      }
      if (tasks.length > 0) await Promise.all(tasks)
    }
    await Promise.all([program(), roots(), drive(), files(), checkpoint()].map(p => p.catch(() => {})))
  }

  /** Whether this replica runs derivations (every policy but `claims-only`). */
  get executes(): boolean {
    return this.#options.policy.mode !== 'claims-only'
  }

  /** Whether this replica holds answers it took from claims and has not run itself. */
  get hasClaimed(): boolean {
    if (this.#displaced.size > 0) return true
    for (const a of this.#answers.values()) if (a.basis === 'claimed') return true
    return false
  }

  /**
   * Resolve and independently execute only this granted request. Finite continuation
   * consumers use this boundary so verifying one predecessor never starts unrelated work.
   */
  async verifyRequest(request: DeriveRequest, view?: DeriveView): Promise<DerivationAnswer | undefined> {
    if (this.#refusal(request) !== null) return undefined
    request = this.#capture(request)
    await this.#resolve(request, view)
    // Preserve the profile's refusal when resolving. A qualifying claim
    // cannot authorize execution on a claims-only replica either.
    if (!this.executes) return undefined
    const answer = this.known(request)
    if (answer?.basis === 'claimed') await this.#verifyAnswer(answer)
    return this.known(request)
  }

  /**
   * A descriptor this table fetched by itself (for claims) came without the nodes it names: fetch
   * those once, with what they link, before the first run here, so the run does not restart for
   * each node of them.
   * Best effort: the run faults in whatever is still missing.
   */
  async #prefetchProgram(fn: string): Promise<void> {
    const fetchProgram = this.#options.fetchProgram
    if (fetchProgram === undefined || !this.#descriptorAlone.has(fn) || this.#programFetched.has(fn)) return
    await fetchProgram(fn).then(() => { this.#programFetched.add(fn) }, () => {})
  }

  async #verifyAnswer(a: DerivationAnswer): Promise<DerivationOverturn | null> {
    const d = await this.#descriptor(a.request.fn)
    const executed = await this.#executed(d, a.request, a.keys, a.view)
    if (this.#answers.get(a.keys.execKey) === a) this.#learn(executed)
    this.#displaced.delete(a)
    this.#options.onVerify?.(a)
    // An incomplete read set could make a matching output get reused in a later, different view.
    if (executed.outputRoot === a.outputRoot && (a.view === undefined || executed.readsRoot === a.readsRoot)) {
      this.#verified.add(a.keys.execKey)
      return null
    }
    this.#overturned++
    this.#overturnedKeys.add(a.keys.execKey)
    const disproof = claimKey(a.keys, a.readsRoot, a.outputRoot)
    this.#disproved.add(disproof)
    const overturn: DerivationOverturn = { request: a.request, drvHash: a.keys.drvHash, disproof, claimedOutputRoot: a.outputRoot, executedOutputRoot: executed.outputRoot, claimers: a.claimers }
    this.#options.onOverturn?.(overturn)
    return overturn
  }

  /** How the answers this table holds were obtained (`DerivationAttestation`). */
  attestation(): DerivationAttestation {
    let executed = 0, claimed = 0, proven = 0, verified = 0
    const claimers = new Set<string>()
    for (const [execKey, a] of this.#answers) {
      if (a.basis === 'proven') proven++
      else if (a.basis === 'claimed') {
        claimed++
        for (const c of a.claimers) claimers.add(c)
      } else if (this.#verified.has(execKey)) verified++
      else executed++
    }
    return { executed, claimed, proven, verified, overturned: this.#overturned, pending: this.#pending.size, claimers: [...claimers].sort() }
  }

  /** How the answer to one request (`DerivationAnswer.keys.execKey`) was obtained, if this table holds it. */
  step(execKey: string): DerivationStep | undefined {
    const a = this.#answers.get(execKey)
    if (a === undefined) {
      const p = this.#pending.get(execKey)
      return p === undefined ? undefined : { drvHash: p.keys.drvHash, basis: 'pending', claimers: [] }
    }
    const basis = a.basis === 'claimed' ? 'claimed' : a.basis === 'proven' ? 'proven'
      : this.#overturnedKeys.has(execKey) ? 'overturned' : this.#verified.has(execKey) ? 'verified' : 'executed'
    return { drvHash: a.keys.drvHash, basis, claimers: a.claimers, ...(a.proofRef === undefined ? {} : { proofRef: a.proofRef }) }
  }

  /**
   * A fold of `factIds` ended, `steps` of them still pending. A fold runs facts ahead of their turn
   * (docs/PARALLEL_FOLDS.md), and what such a run asked for on a state that was not the fact's is
   * no step of the log: only `steps` stay pending for them.
   */
  endFold(factIds: ReadonlySet<string>, steps: readonly PendingStep[] = []): void {
    for (const [execKey, p] of this.#pending) {
      if (p.factId === undefined || !factIds.has(p.factId)) continue
      const same = steps.filter(s => s.derivation === p.keys.drvHash)
      if (same.length === 0) this.#pending.delete(execKey)
      else if (!same.some(s => s.factId === p.factId)) this.#pending.set(execKey, { ...p, factId: same[0]!.factId })
    }
  }

  /** The requests pending for the fold of `factId` (`step` names them `pending`). */
  pendingFor(factId: string): readonly string[] {
    return [...this.#pending].filter(([, p]) => p.factId === factId).map(([k]) => k)
  }

  /**
   * Check again every proven answer `select` picks (the user's "check the proof"): adopt its proof
   * anew with this replica's verifier. One that no longer verifies is dropped, so the step is
   * answered another way when it is needed again. Returns how many it checked and how many failed.
   */
  async recheckProofs(select?: (execKey: string) => boolean): Promise<{ readonly checked: number; readonly failed: number }> {
    let checked = 0, failed = 0
    for (const [execKey, a] of [...this.#answers]) {
      if (a.basis !== 'proven' || (select !== undefined && !select(execKey))) continue
      const d = await this.#descriptor(a.request.fn)
      checked++
      const again = d.profile === WASI_PROC_V3_PROFILE && this.#options.proofs !== undefined
        ? await this.#fromProofs(d, a.request, a.keys, a.view)
        : null
      if (again !== null && again.outputRoot === a.outputRoot && again.proofRef === a.proofRef) continue
      failed++
      if (this.#answers.get(execKey) === a) { this.#answers.delete(execKey); this.#validIn.delete(execKey) }
    }
    return { checked, failed }
  }

  /**
   * Run every answer this replica took from claims. One that matches becomes executed; one that
   * does not is replaced by what running it gave, and reported (`onOverturn`): a fold that used it
   * must fold again. `select` runs only the answers it picks (a sampled audit). `tally` counts
   * across calls: a caller that runs it again after fetching what a run lacked (an answer verified
   * before the fault is no longer claimed, so a second call skips it) passes the same one.
   */
  async verifyClaimed(select?: (answer: DerivationAnswer) => boolean, tally: VerifyTally = { verified: 0, overturned: [] }): Promise<{ readonly verified: number; readonly overturned: readonly DerivationOverturn[] }> {
    for (const a of [...this.#displaced, ...this.#answers.values()]) {
      if (a.basis !== 'claimed' || (select !== undefined && !select(a))) continue
      const overturn = await this.#verifyAnswer(a)
      if (overturn === null) {
        tally.verified++
        continue
      }
      tally.overturned.push(overturn)
    }
    return { verified: tally.verified, overturned: [...tally.overturned] }
  }

  /**
   * The output eligible claims agree on for this context, or null (none reached the threshold, or
   * two did: a dispute, which is reported and executed instead of tie-broken).
   */
  async #fromClaims(d: DerivationDescriptor, request: DeriveRequest, keys: DeriveKeys, policy: ClaimPolicy, view?: DeriveView, run?: DeriveScheduling): Promise<DerivationAnswer | 'disputed' | null> {
    // A replica that cannot run it must have what the claims name; one that can runs instead
    const strict = policy.mode === 'claims-only'
    const bySigner = this.#eligibleClaimOutputs(keys.drvHash, d.profile, policy)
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
    // Fetch any missing reads/output JSON nodes for eligible claims in one batch (without pulling
    // linked machine page trees) so a cold `trust` replica takes valid claims instead of re-running.
    const partition = this.partition
    const readPart = this.#readPartition
    const sortedReads = [...byRun.keys()].sort()
    if (partition !== 'public' && this.#options.privateContent?.get !== undefined && sortedReads.length > 0) {
      // Decrypt any missing sealed private claim outputs/reads into local `'private'` CAS, verifying CAS hashes.
      // Whether the node is held, or was decrypted from `contentRef` and hashes to it.
      const hydratePrivate = async (expectedRef: string, contentRef: JsonValue | undefined, reads: boolean): Promise<boolean> => {
        if (contentRef === undefined) return false
        const m = CAS_REF.exec(expectedRef)
        if (m === null) return false
        if (await this.#options.cas.get(m[1]!, 'private') !== null) return true
        const bytes = await this.#options.privateContent!.get(contentRef).catch(() => null)
        if (bytes === null) return false
        let parsed: JsonValue
        try {
          parsed = JSON.parse(new TextDecoder().decode(bytes)) as JsonValue
          canonicalJson(parsed, reads ? READ_SET_LIMITS : undefined)
        } catch { return false }
        const links = contentResourceHashes([parsed])
        if (computeCasHash(bytes, links) !== m[1]!) return false
        await this.#options.cas.put(bytes, links, 'private')
        return true
      }
      // Only claims of the signers counted for this run (trusted, at the threshold), each in turn:
      // a claim whose sealed copy is missing or wrong does not keep the next from being taken.
      const firstHydrated = async (expectedRef: string, refs: readonly JsonValue[], reads: boolean): Promise<void> => {
        for (const ref of refs) if (await hydratePrivate(expectedRef, ref, reads)) return
      }
      const rawClaims = (this.#options.claims?.(keys.drvHash) ?? []).filter(c => c.runtime === d.profile)
      for (const readsRoot of sortedReads) {
        const enough = [...byRun.get(readsRoot)!.entries()].filter(([, signers]) => signers.size >= policy.threshold)
        if (enough.length === 0) continue
        const voters = new Set(enough.flatMap(([, signers]) => [...signers]))
        await firstHydrated(readsRoot, rawClaims.filter(c => c.readsRoot === readsRoot && voters.has(c.signerHex) && c.readsContentRef !== undefined)
          .map(c => c.readsContentRef!), true)
        for (const [outputRoot, signers] of enough) {
          await firstHydrated(outputRoot, rawClaims.filter(c => c.readsRoot === readsRoot && c.outputRoot === outputRoot && signers.has(c.signerHex) && c.outputContentRef !== undefined)
            .map(c => c.outputContentRef!), false)
        }
      }
    }
    if (partition === 'public' && this.#options.fetchClaimNodes !== undefined && sortedReads.length > 0) {
      const missing: string[] = []
      const checked = new Set<string>()
      const checkRef = async (ref: string): Promise<void> => {
        const m = CAS_REF.exec(ref)
        if (m === null) return
        const hash = m[1]!
        if (checked.has(hash)) return
        checked.add(hash)
        if (await this.#options.cas.get(hash, readPart) === null) missing.push(hash)
      }
      for (const readsRoot of sortedReads) {
        const enough = [...byRun.get(readsRoot)!.entries()].filter(([, signers]) => signers.size >= policy.threshold)
        if (enough.length === 0) continue
        await checkRef(readsRoot)
        for (const [outputRoot] of enough) await checkRef(outputRoot)
      }
      if (missing.length > 0) await this.#options.fetchClaimNodes(missing).catch(() => {})
    }
    // Every read set valid for this context, each checked once
    const qualifying: { outputRoot: string; readsRoot: string; reads: JsonValue; signers: string[] }[] = []
    for (const readsRoot of sortedReads) {
      const byOut = byRun.get(readsRoot)!
      const enough = [...byOut.entries()].filter(([, signers]) => signers.size >= policy.threshold)
      if (enough.length === 0) continue
      const reads = await this.#readJson(readsRoot, strict, true)
      if (reads === undefined || !(await this.#valid(d, request, reads, view, run))) continue
      const unnamed = isOneShot(d, request) && namesNoReads(reads)
      for (const [outputRoot, signers] of enough) {
        const key = claimKey(keys, readsRoot, outputRoot)
        if (this.#disproved.has(key) || this.#options.isDisproved?.(key) === true) continue
        // Claims of Chronolog 0.3.5 and before: the refusal may be of another drive's files
        if (unnamed) {
          const output = await this.#readJson(outputRoot, strict)
          if (output === undefined || isWasiProcV3Refusal(output)) continue
        }
        qualifying.push({ outputRoot, readsRoot, reads, signers: [...signers].sort() })
      }
    }
    const outputs = new Set(qualifying.map(q => q.outputRoot))
    if (outputs.size > 1) {
      this.#options.onDispute?.({ request, drvHash: keys.drvHash, outputs: qualifying.map(({ reads: _reads, ...q }) => q) })
      return 'disputed'
    }
    if (qualifying.length === 0) return null
    const output = await this.#readJson(qualifying[0]!.outputRoot, strict)
    if (output === undefined) return null
    if (d.profile === MACHINE_PROFILE || (d.profile === WASI_PROC_V3_PROFILE && isWasiQuantum(request.inputs))) {
      // The machines or the process this output names resume from roots its claimers' runs touched: remember where that advice is
      const taken = qualifying[0]!
      const hint = this.#options.claims?.(keys.drvHash).find(c => c.hotPages !== undefined && c.outputRoot === taken.outputRoot && c.readsRoot === taken.readsRoot)?.hotPages
      if (hint !== undefined) {
        for (const root of contentResourceHashes([output])) remember(this.#hintRefs, root, hint)
        this.#options.onResumeAdvice?.(hint)
      }
    }
    return {
      profile: d.profile, request, keys, output,
      outputRoot: qualifying[0]!.outputRoot,
      readsRoot: qualifying[0]!.readsRoot,
      basis: 'claimed',
      claimers: [...new Set(qualifying.flatMap(q => q.signers))].sort(),
      reads: qualifying[0]!.reads,
      ...(doesQueryLog(d) ? { view } : {}),
    }
  }

  /**
   * The newest answer this table executed for `request`'s derivation in another context whose read
   * set is valid in this one, as the answer here; null when none is. One-shot `wasi-proc-v3` runs
   * only: a quantum resumes a process, claims keep their quorum, and a proof can fail its re-check.
   */
  async #sameRun(d: DerivationDescriptor, request: DeriveRequest, keys: DeriveKeys, view?: DeriveView, run?: DeriveScheduling): Promise<DerivationAnswer | null> {
    if (d.profile !== WASI_PROC_V3_PROFILE || isWasiQuantum(request.inputs) || (doesQueryLog(d) && view === undefined)) return null
    const earlier = this.#byDerivation.get(keys.drvHash)
    if (earlier === undefined) return null
    for (let i = earlier.length - 1; i >= 0; i--) {
      const a = earlier[i]!
      if (a.keys.execKey === keys.execKey || this.#disprovedSince(a)) continue
      if (!(await this.#holds(d, request, a, view, run))) continue
      return { ...a, request, keys, view: doesQueryLog(d) ? view : undefined }
    }
    return null
  }

  #learn(a: DerivationAnswer): void {
    if (a.basis === 'executed' && a.profile === WASI_PROC_V3_PROFILE && !isWasiQuantum(a.request.inputs)) {
      const kept = this.#byDerivation.get(a.keys.drvHash) ?? []
      if (!kept.some(k => k.keys.execKey === a.keys.execKey)) {
        kept.push(a)
        if (kept.length > SAME_RUN_KEPT) kept.shift()
        this.#byDerivation.set(a.keys.drvHash, kept)
      }
    }
    if (a.profile === CONTINUATION_PROFILE) {
      if (a.basis !== 'executed' || a.continuationStepRef === undefined) throw new Error('CONTINUATION_EXECUTION_REQUIRED')
      this.#executedSteps.add(a.continuationStepRef)
      Object.freeze(a.keys)
      Object.freeze(a.claimers)
      Object.freeze(a)
    }
    const previous = this.#answers.get(a.keys.execKey)
    if (previous?.basis === 'claimed' && previous.view !== undefined) this.#displaced.add(previous)
    this.#answers.set(a.keys.execKey, a)
    if (a.view !== undefined) this.#validIn.set(a.keys.execKey, new WeakMap([[a.view.topics, queryPrograms(a.view)]]))
    this.#options.onAnswer?.(a)
  }

  /**
   * A stored JSON value that links every content it names (as `#executed` stores it, so that
   * holding the root's closure is holding what it names); anything else counts as absent. Absent
   * content is skipped, or (`strict`) fetched: the fold waits for it.
   */
  async #readJson(ref: string, strict = false, reads = false): Promise<JsonValue | undefined> {
    const m = CAS_REF.exec(ref)
    if (m === null) return undefined
    const node = await this.#options.cas.get(m[1]!, this.#readPartition)
    if (node === null) {
      if (strict) throw new MissingDependencyError(m[1]!, 'cas')
      return undefined
    }
    let value: JsonValue
    try {
      value = JSON.parse(new TextDecoder().decode(node.bytes)) as JsonValue
      // Claimed metadata is untrusted. Oversized/deep values are ineligible evidence,
      // never a host failure that prevents trust-mode execution fallback.
      canonicalJson(value, reads ? READ_SET_LIMITS : undefined)
    } catch { return undefined }
    const links = new Set(node.links)
    return contentResourceHashes([value]).every(h => links.has(h)) ? value : undefined
  }

  /**
   * A run reads only what its request names (inputs, context, a claimed read set) and its
   * descriptor: the reducer that asked could read all of it, so it is held wherever the fold runs.
   * Anything else it reaches for ends it `content:undeclared`, which `#execute` treats as a fault of
   * the run, never as its outcome: a replica that trusted a claim would otherwise fold differently.
   */
  #invoke(d: MachineDescriptor, method: 'derive' | 'query', state: JsonValue, payload: JsonValue, view: DeriveView | undefined, run?: DeriveScheduling,
    onWorkingSets?: (sets: readonly MachineWorkingSet[]) => void) {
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
      // A machine run is long work, unless the call that asked waits on it
      ...scheduled(run, method === 'derive' ? 'long' : undefined),
      ...(onWorkingSets !== undefined ? { onMachineWorkingSets: onWorkingSets } : {}),
    })
  }

  /**
   * Before a machine run, or a quantum of a resident Wasm process, here: fetch the memory pages it is
   * likely to touch, one request per tree level (docs/LAZY_MEMORY.md, D), so it does not stop for
   * each page it lacks. The advice is what a run touched at a root this request resumes from: a
   * claim of this very run, or the claim of the answer whose output named the root. Best effort and
   * outside the run: what it fetches changes what this replica holds, never what the run reads,
   * outputs or is charged.
   */
  /** Prefetch the pages of `resumes` that this run's claims or a claimed answer's advice name; the roots it had advice for. */
  async #prefetchPages(keys: DeriveKeys, resumes: readonly string[]): Promise<ReadonlySet<string>> {
    const fetch = this.#options.fetchClaimNodes
    const partition = this.partition
    if (fetch === undefined || partition !== 'public') return new Set()
    const advised = new Set(resumes.filter(h => this.#pagesHeld.has(h)))
    const roots = resumes.filter(h => !this.#pagesHeld.has(h))
    if (roots.length === 0) return advised
    const refs = new Set<string>()
    for (const c of this.#options.claims?.(keys.drvHash) ?? []) if (c.hotPages !== undefined) refs.add(c.hotPages)
    for (const root of roots) {
      const ref = this.#hintRefs.get(root)
      if (ref !== undefined && !this.#hotPages.has(root)) refs.add(ref)
    }
    const unread = [...refs].flatMap(r => {
      const h = CAS_REF.exec(r)?.[1]
      return h !== undefined && !this.#hintsRead.has(h) ? [h] : []
    }).slice(0, HOT_PAGES_NODES_PER_RUN)
    const absent: string[] = []
    for (const h of unread) if (await this.#options.cas.get(h, partition) === null) absent.push(h)
    if (absent.length > 0) await fetch(absent).catch(() => {})
    for (const h of unread) {
      remember(this.#hintsRead, h, true)
      const node = await this.#options.cas.get(h, partition)
      if (node === null || node.bytes.byteLength > HOT_PAGES_NODE_BYTES) continue
      this.#rememberHotPages(node.bytes)
    }
    for (const root of roots) {
      const pages = this.#hotPages.get(root)
      if (pages === undefined) continue
      advised.add(root)
      remember(this.#pagesHeld, root, true)
      await prefetchMerklePages(this.#options.cas, root, pages, { partition, fetch }).catch(() => 0)
    }
    return advised
  }

  /** The working sets of a hot-pages node, by each root they leave or reach; the sets. */
  #rememberHotPages(bytes: Uint8Array): ReturnType<typeof parseMachineHotPages> {
    const sets = parseMachineHotPages(bytes)
    for (const set of sets ?? []) {
      for (const root of [set.from, ...set.to]) if (root !== null && !this.#hotPages.has(root)) remember(this.#hotPages, root, set.pages)
    }
    return sets
  }

  /**
   * Prefetch, through `fetch`, the pages a claimed answer's advice (`hotPages`, as `onResumeAdvice`
   * named it) records under each root its machine or process resumes from next, one request per
   * tree level (idle prefetch, docs/LAZY_MEMORY.md#idle-prefetch). A root is held, and never
   * fetched again, only once all its pages came: a prefetch stopped part way runs again. Throws
   * what `fetch` throws.
   */
  async prefetchAdvised(hotPages: string, fetch: (hashes: readonly string[]) => Promise<void>): Promise<void> {
    const h = CAS_REF.exec(hotPages)?.[1]
    const partition = this.partition
    if (h === undefined || partition !== 'public') return
    if (await this.#options.cas.get(h, partition) === null) await fetch([h])
    const node = await this.#options.cas.get(h, partition)
    if (node === null || node.bytes.byteLength > HOT_PAGES_NODE_BYTES) return
    remember(this.#hintsRead, h, true)
    // `prefetchMerklePages` goes on past a level it could not fetch: a stop must end it, undone
    let stopped: { readonly error: unknown } | null = null
    const tracked = async (hashes: readonly string[]): Promise<void> => {
      if (stopped !== null) throw stopped.error
      await fetch(hashes).catch((error: unknown) => {
        stopped = { error }
        throw error
      })
    }
    for (const set of this.#rememberHotPages(node.bytes) ?? []) {
      for (const root of set.to) {
        if (root === null || this.#pagesHeld.has(root)) continue
        await prefetchMerklePages(this.#options.cas, root, set.pages, { partition, fetch: tracked })
        if (stopped !== null) throw (stopped as { readonly error: unknown }).error
        remember(this.#pagesHeld, root, true)
      }
    }
  }

  /** The memory root a quantum resumes from: its checkpoint's (fetched if this replica lacks it), or none. */
  async #quantumMemoryRoot(inputs: JsonValue): Promise<{ readonly root: string; readonly bytes: number }[]> {
    const fetch = this.#options.fetchClaimNodes
    const checkpoint = isWasiQuantum(inputs) ? (inputs as { readonly quantum: { readonly checkpointRoot?: unknown } }).quantum.checkpointRoot : undefined
    const hash = typeof checkpoint === 'string' ? CAS_REF.exec(checkpoint)?.[1] : undefined
    if (hash === undefined) return []
    const partition = this.partition
    const readPart = this.#readPartition
    let node = await this.#options.cas.get(hash, readPart)
    if (node === null && partition === 'public' && fetch !== undefined) {
      await fetch([hash]).catch(() => {})
      node = await this.#options.cas.get(hash, readPart)
    }
    if (node === null || node.bytes.byteLength > HOT_PAGES_NODE_BYTES * 16) return []
    try {
      const parsed = JSON.parse(new TextDecoder().decode(node.bytes)) as { readonly format?: unknown; readonly memoryRoot?: unknown; readonly memoryBytes?: unknown }
      const root = (parsed.format === WASM_MERKLE_CHECKPOINT_FORMAT || parsed.format === WASM_LINKED_HOST_CHECKPOINT_FORMAT) && typeof parsed.memoryRoot === 'string' ? CAS_REF.exec(parsed.memoryRoot)?.[1] : undefined
      const bytes = typeof parsed.memoryBytes === 'number' && Number.isSafeInteger(parsed.memoryBytes) && parsed.memoryBytes >= 0 ? parsed.memoryBytes : 0
      return root === undefined ? [] : [{ root, bytes }]
    } catch {
      return []
    }
  }

  #contentInScope(ref: JsonValue): boolean {
    if (ref === null || typeof ref !== 'object' || Array.isArray(ref)) return false
    const group = (ref as Record<string, JsonValue>).group
    if (group !== undefined && typeof group !== 'string') return false
    return (group ?? 'default') === (this.#options.memoScope ?? 'default')
  }

  #queryTopicFn(view: DeriveView | undefined, maxFuel: number, run?: DeriveScheduling, factId?: string): ProcTopicQueryFn | undefined {
    if (view === undefined) return undefined
    const partition = this.#options.partition ?? 'public'
    return async (topicName: string, query: JsonValue) => {
      if (topicName === '$topics' && !Object.hasOwn(view.topics, '$topics')) {
        return { value: Object.keys(view.topics).sort() }
      }
      if (topicName === '$content' && partition !== 'public') {
        const bridge = this.#options.privateContent
        if (bridge === undefined || query === null || typeof query !== 'object' || Array.isArray(query)) {
          return { error: 'content:unavailable' }
        }
        const q = query as Record<string, JsonValue>
        if (q.action === 'get' && q.ref !== undefined) {
          // Only this domain's group: another group's content (which this replica may or may not
          // decrypt) would leak into this partition and make its state depend on local keys.
          if (!this.#contentInScope(q.ref)) return { error: 'content:out_of_scope' }
          // Content of this group that is here but whose epoch key this device does not hold (yet) is
          // a fault of the device: the fold waits for the key. A reference nobody holds, a malformed
          // or foreign one answers `content:not_found` alike on every replica.
          const group = this.#options.memoScope ?? 'default'
          const bytes = await bridge.get(q.ref).catch((error: unknown) => contentFault(error, 'get', group, (q.ref as Record<string, JsonValue>).epoch))
          return bytes !== null ? { value: bytesToBase64(bytes) } : { error: 'content:not_found' }
        }
        if (q.action === 'seal' && typeof q.base64 === 'string' && typeof q.mediaType === 'string') {
          if (bridge.seal === undefined) return { error: 'content:seal_unavailable' }
          const epoch = this.#options.epochForFact?.(factId)
          // Convergent: the same bytes, media type, group and epoch give the same reference on every
          // replica (its id commits to the epoch key and the plaintext digest), so a run seals
          // identically wherever it runs and a repeated seal stores nothing new. A device fault (an
          // epoch it cannot name, a key it lacks) stops the run, never answers the guest differently:
          // `content:seal_unavailable` then would make it write an unsealed tree instead.
          const ref = await bridge.seal(base64ToBytes(q.base64), q.mediaType, epoch).catch((error: unknown) => contentFault(error, 'seal', this.#options.memoScope ?? 'default', epoch))
          return ref !== null ? { value: ref } : { error: 'content:seal_unavailable' }
        }
        return { error: 'content:invalid_request' }
      }
      const topicState: JsonValue = Object.hasOwn(view.topics, topicName) ? view.topics[topicName]! : null
      const binding = view.topicBindings?.[topicName]
      if (binding === undefined) return { value: topicState }
      const res = await this.#options.sandbox.invoke({
        imports: binding.imports ?? view.imports,
        ...(view.topicBindings !== undefined ? { topicBindings: view.topicBindings } : {}),
        builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
        moduleSpecifier: binding.module,
        ...(binding.closedImports === true ? { closedImports: true } : {}),
        exportName: binding.export ?? 'default',
        method: 'query',
        logId: this.#options.logId ?? null,
        state: topicState,
        payload: query,
        topics: view.topics,
        executionState: null,
        publicOnly: partition === 'public',
        ...(binding.config !== undefined ? { config: binding.config } : {}),
        cas: this.#options.cas,
        casPartition: partition,
        derive: {
          answer: () => ({ error: 'derive:read_only' }),
          resolve: async () => {},
        },
        readOnly: true,
        maxMemoryBytes: 128 * 1024 * 1024,
        maxFuel,
        // The run that asks waits on the answer: a pooled host never queues it
        ...scheduled({ ...run, nested: true }),
      })
      return res.ok ? { value: res.value } : { error: `${res.code}${res.detail ? `:${res.detail}` : ''}` }
    }
  }

  /**
   * Whether `answer`, of this request's derivation in some context, is its answer in this one
   * (`#valid`). A one-shot refusal that does not name what it read (`namesNoReads`) never is.
   */
  async #holds(d: DerivationDescriptor, request: DeriveRequest, answer: Pick<DerivationAnswer, 'output' | 'reads'>, view?: DeriveView, run?: DeriveScheduling): Promise<boolean> {
    if (isOneShot(d, request) && isWasiProcV3Refusal(answer.output) && namesNoReads(answer.reads)) return false
    return this.#valid(d, request, answer.reads, view, run)
  }

  /**
   * Whether a run that read `reads` would read the same in this request's context (and, for a
   * descriptor that queries the log, in this view): the descriptor's `valid` query decides.
   */
  async #valid(d: DerivationDescriptor, request: DeriveRequest, reads: JsonValue, view?: DeriveView, run?: DeriveScheduling): Promise<boolean> {
    if (d.profile === CONTINUATION_PROFILE) return false
    if (d.profile === WASI_PROCESS_PROFILE) return canonicalJson(reads, READ_SET_LIMITS) === canonicalJson({ context: request.context }, READ_SET_LIMITS)
    if (d.profile === WASI_PROC_V3_PROFILE) {
      if (isWasiQuantum(request.inputs)) {
        const mounted = wasiDriveRoot(request.context) !== null
        const recorded = reads !== null && typeof reads === 'object' && 'mountedDrive' in reads ? reads.mountedDrive : undefined
        if ((recorded ?? false) !== mounted) return false
      }
      const queryTopic = d.queriesLog === true ? this.#queryTopicFn(view, d.maxFuel, run) : undefined
      return validateWasiProcV3Reads(this.#options.cas, this.#readPartition, request.context, reads, queryTopic)
    }
    const res = await this.#invoke(d, 'query', request.context, { query: 'valid', inputs: request.inputs, reads }, view, run)
    return res.ok && res.value === true
  }

  /**
   * A WASI run, where the sandbox's host runs reducer calls (`ReducerSandbox.runJob`: a reducer
   * worker, so a long run never stalls this thread), else here. `runDerivationJob` runs it either way.
   * A worker runs it with the session's live worker-safe jets (docs/KERNEL_WORKER.md "Jets on
   * workers"). A run whose jet a worker cannot run stays here: a worker running the canonical engine
   * would make it many times slower.
   */
  async #runJob(job: DerivationJob, queryTopic?: ProcTopicQueryFn, run?: DeriveScheduling): Promise<DerivationJobResult> {
    const sb = this.#options.sandbox as DerivationTableOptions['sandbox'] & { readonly jetRegistry?: JetRegistry; readonly jetRunsOnWorkers?: (jet: ChronologJet) => boolean }
    // One-shot builds go with the run, to a worker too (as host reads): kept here, by the session's rules.
    const env = { cas: this.#options.cas, ...(queryTopic === undefined ? {} : { queryTopic }), ...scheduled(run),
      ...(this.#zkVerifier === undefined ? {} : { zkVerifier: this.#zkVerifier }),
      ...(this.#options.builds === undefined ? {} : { programBuilds: wasiProgramBuilds(this.#options.builds, this.#options.prefetchRun) }) }
    if (sb.runJob !== undefined && !jetStaysHere(job, sb.jetRegistry, jet => sb.jetRunsOnWorkers?.(jet) ?? jetRunsOnWorkers(jet))) return sb.runJob(job, env)
    return runDerivationJob(job, {
      ...env, ...(sb.jetRegistry === undefined ? {} : { jetRegistry: sb.jetRegistry }),
      ...(this.#options.builds === undefined ? {} : { builds: this.#options.builds }),
      // A lazy resume brings the pages it misses without ending the run (public checkpoints only)
      ...(this.partition === 'public' && this.#options.fetchClaimNodes !== undefined ? { fetchNodes: this.#options.fetchClaimNodes } : {}),
    })
  }

  /**
   * Run it: the descriptor's host `derive`, which answers `{ output, reads }`. A run that fails in
   * the guest is an output too (it fails for everyone who reads the same). A one-shot WASI run
   * names what it had read by then; a machine host that fails names nothing, so its read set is the
   * whole context.
   */
  async #execute(d: DerivationDescriptor, request: DeriveRequest, maxReplaySteps: number, view?: DeriveView, signal?: AbortSignal, run?: DeriveScheduling, factId?: string): Promise<{ output: JsonValue; reads: JsonValue; observed?: DerivationJobResult['observed']; workingSets?: readonly MachineWorkingSet[] }> {
    if (d.profile === CONTINUATION_PROFILE) {
      const runner = this.#continuationRunners.get(request.fn)
      if (runner === undefined) throw new FoldInterruptedError({
        reason: 'host-fault', detail: `CONTINUATION_RUNNER_UNAVAILABLE:${request.fn}`,
      })
      this.#options.onRun?.(d.profile)
      const cas = this.#options.cas
      const prepared = await prepareContinuation(cas, request, this.#options.logId, this.#executedSteps, maxReplaySteps)
      for (const edge of prepared.replay) {
        // Every edge goes through the same adapter and durable step write. No nested
        // replay, signed claims, or publication of old steps as work of the new fact.
        const verified = await this.#executed(d, edge.request, this.#keys(edge.request, d), undefined, 0, undefined, run)
        if (verified.continuationStepRef !== edge.ref) throw new Error('CONTINUATION_CANDIDATE_MISMATCH')
        this.#executedSteps.add(edge.ref)
      }
      const output = await checkedContinuationOutput(cas, await runner(cas, d, prepared.inputs), prepared)
      return { output, reads: { context: null } }
    }
    this.#options.onRun?.(d.profile)
    if (d.profile === WASI_PROC_V3_PROFILE) {
      const sb = this.#options.sandbox as { readonly auditMode?: boolean }
      const keys = this.#keys(request, d)
      const queryTopic = d.queriesLog === true ? this.#queryTopicFn(view, d.maxFuel, run, factId) : undefined
      const resume = await this.#quantumMemoryRoot(request.inputs)
      const advised = await this.#prefetchPages(keys, resume.map(r => r.root))
      // A one-shot run this device may have to stop runs where an abort can end it. A job's step
      // stops at its fuel slices instead.
      const lane = signal !== undefined && !isWasiQuantum(request.inputs) ? this.#options.runLane : undefined
      const res = lane !== undefined ? await lane.run({
        cas: this.#options.cas, descriptor: d, inputs: request.inputs, context: request.context,
        partition: this.#options.partition ?? 'public', drvHash: keys.drvHash, ...(this.#memoScope !== undefined ? { memoScope: this.#memoScope } : {}), ...(queryTopic !== undefined ? { queryTopic } : {}),
        ...(sb.auditMode !== undefined ? { auditMode: sb.auditMode } : {}),
        // Loaded lazily over the run-lane channel only if the guest invokes `chronolog_proc.zk_verify`.
        ...(this.#zkVerifier === undefined ? {} : { zkVerifier: this.#zkVerifier }),
      }, signal!) : await this.#runJob({
        kind: 'wasi-proc-v3',
        descriptor: d,
        inputs: request.inputs,
        context: request.context,
        partition: this.#options.partition ?? 'public',
        ...(sb.auditMode !== undefined ? { auditMode: sb.auditMode } : {}),
        drvHash: keys.drvHash,
        ...(this.#memoScope !== undefined ? { memoScope: this.#memoScope } : {}),
      }, queryTopic, run)
      const reads = isWasiQuantum(request.inputs) && wasiDriveRoot(request.context) !== null
        ? { ...(res.reads as Record<string, JsonValue>), mountedDrive: true }
        : res.reads!
      const usage = (res.output as { usage?: UsageVector } | null)?.usage
      if (usage !== undefined && typeof usage === 'object') this.#options.onUsage?.(usage)
      // A resident process's step whose output is past the limits is refused, as a one-shot run is
      if (!fitsWasiProcV3Output(res.output)) return { output: { rejected: 'wasi:output_too_large' }, reads: storedWasiProcV3Reads(reads as JsonValue, request.context) }
      // A resident process that resumed with no advice: the rest of its image may come while idle
      if ('workingSet' in res && res.workingSet !== undefined) {
        for (const r of resume) if (!advised.has(r.root)) this.#options.onBlindResume?.(r.root, r.bytes)
      }
      // No cross-view reuse for a quantum that queried a log topic.
      const log = (res.reads as { log?: unknown } | undefined)?.log
      const observed = 'observed' in res && Array.isArray(log) && log.length === 0 ? res.observed : undefined
      return { output: res.output, reads: storedWasiProcV3Reads(reads as JsonValue, request.context), observed, ...('workingSet' in res && res.workingSet !== undefined ? { workingSets: [res.workingSet] } : {}) }
    }
    if (d.profile === WASI_PROCESS_PROFILE) {
      const res = await this.#runJob({ kind: 'wasi-process', descriptor: d, input: request.inputs, partition: this.#options.partition ?? 'public' }, undefined, run)
      const usage = (res.output as { usage?: UsageVector } | null)?.usage
      if (usage !== undefined && typeof usage === 'object') this.#options.onUsage?.(usage)
      return { output: res.output, reads: { context: request.context } }
    }
    await this.#prefetchPages(this.#keys(request, d), contentResourceHashes([request.inputs, request.context]))
    let workingSets: readonly MachineWorkingSet[] = []
    const res = await this.#invoke(d, 'derive', null, { inputs: request.inputs, context: request.context, emulator: d.emulator }, view, run, sets => { workingSets = sets })
    if (res.usage !== undefined) this.#options.onUsage?.(res.usage)
    if (!res.ok && (res.code === 'content:undeclared' || !(this.#options.isDeterministicCode?.(res.code) ?? false))) {
      // Not the run's outcome but this device's: the fold waits and tries again
      throw new FoldInterruptedError({ reason: 'host-fault', detail: `DERIVATION_RUN_FAILED:${res.code}${res.detail === undefined ? '' : `: ${res.detail}`}` })
    }
    const v = res.ok ? res.value as { output?: JsonValue; reads?: JsonValue } | null : null
    if (v !== null && typeof v === 'object' && 'output' in v && v.output !== undefined && v.reads !== undefined) return { output: v.output, reads: v.reads, workingSets }
    return { output: { rejected: res.ok ? 'derive:invalid_output' : res.code }, reads: { context: request.context } }
  }
}

/** A run's scheduling fields (`priority`, `nested`) for a reducer call or job, set ones only; `fallback` when no priority is given. */
function scheduled(run: DeriveScheduling | undefined, fallback?: ComputePriority): { priority?: ComputePriority; nested?: true } {
  const priority = run?.priority ?? fallback
  return { ...(priority === undefined ? {} : { priority }), ...(run?.nested === true ? { nested: true } : {}) }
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
      const ctx = c.context as { readonly reads?: unknown; readonly hotPages?: unknown; readonly outputContentRef?: JsonValue; readonly readsContentRef?: JsonValue } | null
      const readsRoot = ctx !== null && typeof ctx === 'object' && typeof ctx.reads === 'string' && CAS_REF.test(ctx.reads) ? ctx.reads : null
      const hotPages = ctx !== null && typeof ctx === 'object' && typeof ctx.hotPages === 'string' && CAS_REF.test(ctx.hotPages) ? ctx.hotPages : undefined
      const outputContentRef = ctx !== null && typeof ctx === 'object' && ctx.outputContentRef !== undefined ? ctx.outputContentRef : undefined
      const readsContentRef = ctx !== null && typeof ctx === 'object' && ctx.readsContentRef !== undefined ? ctx.readsContentRef : undefined
      const key = `${fact.label}:${c.factId}:${drvHash}:${c.outputRoot}:${readsRoot}:${c.runtime ?? ''}`
      if (this.#seen.has(key)) continue
      this.#seen.add(key)
      let list = this.#byDrv.get(drvHash)
      if (list === undefined) this.#byDrv.set(drvHash, list = [])
      list.push({ runtime: c.runtime, signerHex: c.signerHex, outputRoot: c.outputRoot, readsRoot, factId: c.factId, label: fact.label,
        ...(fact.authorTime !== null ? { atMs: fact.authorTime } : {}), ...(hotPages !== undefined ? { hotPages } : {}),
        ...(outputContentRef !== undefined ? { outputContentRef } : {}), ...(readsContentRef !== undefined ? { readsContentRef } : {}) })
    }
  }

  claims(drvHash: string, label?: string): readonly DerivationClaim[] {
    const list = this.#byDrv.get(drvHash)
    if (list === undefined) return []
    return label === undefined ? list : list.filter(c => c.label === label)
  }
}
