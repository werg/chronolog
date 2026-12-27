import { bytesToHex, equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef, computeCasHash, contentResourceHashes, parseCasRef,
  type CasPartition, type ContentAddressedStore,
} from '@chronolog/records'
import type { DeriveRequest } from './derive-bridge.js'
import type { DerivationAnswer, DerivationTable } from './derivation-table.js'
import { jobSlice, putJobEnd, putJobState, putSlicedJob, readJobState, type SlicedJob, type ToldSlice } from './job-slices.js'
import { MissingDependencyError } from './sandbox-errors.js'
import type { FuelMeter } from './wasm-sandbox.js'
import {
  quantumCheckpointRoot,
  quantumInputDigest,
  verifyWasiProcessChainProof,
  type WasiProcessChainProof,
  type WasiProcessChainStatement,
} from './wasi-process-proof.js'

export const CONTINUATION_DEFINITION_FORMAT = 'chronolog-continuation-definition/v1'
export const CONTINUATION_SEED_FORMAT = 'chronolog-continuation-seed/v1'
export const CONTINUATION_OUTPUT_FORMAT = 'chronolog-continuation-output/v1'
export const CONTINUATION_STEP_FORMAT = 'chronolog-continuation-step/v1'
export const CONTINUATION_SP1_STATE_FORMAT = 'chronolog-continuation-sp1-state/v1'
export const MAX_CONTINUATION_STEPS_PER_CALL = 256
const MAX_METADATA_BYTES = 32_768
const MAX_COUNTER = (1n << 128n) - 1n
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const HEX = /^[0-9a-f]{64}$/u

/** An already interpreted, authenticated input cut. Discovery order and host clocks are absent. */
export interface ContinuationDefinition {
  readonly format: typeof CONTINUATION_DEFINITION_FORMAT
  readonly logId: string
  readonly topic: string
  readonly incarnation: string
  readonly revision: string
  readonly fn: string
  readonly inputs: readonly { readonly name: string; readonly ref: string }[]
  /** Normative work frontier of a step; evaluator chunks never change this value. */
  readonly quantumWork: number
  readonly clock: { readonly epochNanoseconds: string; readonly nanosecondsPerWorkUnit: string }
}

export type ContinuationStatus = 'runnable' | 'waiting' | 'terminated'
export interface ContinuationSeed {
  readonly format: typeof CONTINUATION_SEED_FORMAT
  readonly definition: string
  readonly sequence: number
  readonly stateRef: string
  readonly status: ContinuationStatus
  /** Existing application/checkpoint authority must authenticate this anchor. */
  readonly authorityRef: string
}

/** The pinned descriptor implements this output ABI. This module supplies no new execution engine. */
export interface ContinuationOutput {
  readonly format: typeof CONTINUATION_OUTPUT_FORMAT
  readonly definition: string
  readonly predecessor: string
  readonly sequence: number
  readonly stateRef: string
  readonly status: ContinuationStatus
  /** Buffered intentions, never permission to deliver an effect. */
  readonly intentionsRef: string | null
}

export interface ContinuationStep extends Omit<ContinuationOutput, 'format'> {
  readonly format: typeof CONTINUATION_STEP_FORMAT
  readonly derivationHash: string
  readonly outputRef: string
  readonly readsRef: string
}

export interface ContinuationFrontier {
  readonly ref: string
  readonly sequence: number
  readonly stateRef: string
  readonly status: ContinuationStatus
}

export interface ContinuationView extends ContinuationFrontier {
  readonly definition: string
  readonly target: number
  readonly transitions: number
  readonly pending: boolean
}

/** Canonical CAS state node binding a `ContinuationSeed`/`ContinuationStep` to SP1 quantum roots. */
export interface ContinuationSp1State {
  readonly format: typeof CONTINUATION_SP1_STATE_FORMAT
  readonly module: string
  readonly maxMemoryBytes: number
  readonly stepIndex: number
  readonly ramRoot: string
  readonly checkpointRoot: string
  readonly status: ContinuationStatus
}

export interface VerifyContinuationSp1ChainParams {
  readonly definition: ContinuationDefinition
  readonly fromStateRef: string
  readonly toStateRef: string
  readonly chainProof: WasiProcessChainProof
  /** The checkpoint that the last step left, which the proof names by its root. It says whether the program has ended. */
  readonly endCheckpoint: Uint8Array
  /** What the steps were given on their standard input, one after the other (default: nothing). The proof says it by its hash, and only the caller knows what it should have been. */
  readonly stdin?: readonly Uint8Array[]
  readonly partition?: CasPartition
  readonly trustedStepVks?: ReadonlySet<string>
  readonly trustedAggregatorVks?: ReadonlySet<string>
  readonly expectedSteps?: number
  readonly expectedFuelUsed?: number
  readonly fuel?: FuelMeter
}

export interface VerifiedContinuationSp1Chain {
  readonly statement: WasiProcessChainStatement
  readonly fromState: ContinuationSp1State
  readonly toState: ContinuationSp1State
}

export interface AdvanceContinuationFromSp1ChainParams {
  readonly definition: ContinuationDefinition
  readonly frontier: ContinuationFrontier
  readonly chainProof: WasiProcessChainProof
  /** The checkpoint that the last step left, which the proof names by its root. It says whether the program has ended. */
  readonly endCheckpoint: Uint8Array
  /** What the steps were given on their standard input, one after the other (default: nothing). The proof says it by its hash, and only the caller knows what it should have been. */
  readonly stdin?: readonly Uint8Array[]
  readonly fromStateRef?: string
  readonly intentionsRef?: string | null
  readonly partition?: CasPartition
  readonly trustedStepVks?: ReadonlySet<string>
  readonly trustedAggregatorVks?: ReadonlySet<string>
  readonly expectedSteps?: number
  readonly expectedFuelUsed?: number
  readonly fuel?: FuelMeter
}

export interface ContinuationSp1AdvanceResult extends ContinuationFrontier {
  readonly definition: string
  readonly stepsAdvanced: number
  readonly fuelUsed: number
  readonly state: ContinuationSp1State
  readonly statement: WasiProcessChainStatement
  readonly step: ContinuationStep
}

function invalid(code: string): never { throw new Error(`CONTINUATION_${code}`) }
function record(value: unknown, fields: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) invalid('SHAPE')
  const descriptors = Object.getOwnPropertyDescriptors(value)
  const keys = Reflect.ownKeys(value)
  if (keys.length !== fields.length || keys.some(k => typeof k !== 'string' || !fields.includes(k)) ||
      fields.some(k => !Object.hasOwn(descriptors, k) || !Object.hasOwn(descriptors[k]!, 'value'))) invalid('SHAPE')
  return value as Record<string, unknown>
}
function ref(value: unknown): string { if (typeof value !== 'string' || !REF.test(value)) invalid('REF'); return value }
function sequence(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) invalid('SEQUENCE')
  return value
}
function status(value: unknown): ContinuationStatus {
  if (value !== 'runnable' && value !== 'waiting' && value !== 'terminated') invalid('STATUS')
  return value
}
function counter(value: unknown): string {
  if (typeof value !== 'string' || value.length > 39 || !/^(?:0|[1-9][0-9]*)$/u.test(value) || BigInt(value) > MAX_COUNTER) invalid('COUNTER')
  return value
}
const json = (value: ContinuationDefinition | ContinuationSeed | ContinuationStep | ContinuationSp1State): JsonValue => value as unknown as JsonValue
const links = (value: JsonValue): string[] => [...new Set(contentResourceHashes([value]))].sort()
function encoded(value: JsonValue): Uint8Array {
  const bytes = utf8(canonicalJson(value))
  if (bytes.length > MAX_METADATA_BYTES) invalid('METADATA_LIMIT')
  return bytes
}
async function requirePublicNodes(cas: ContentAddressedStore, references: readonly string[]): Promise<void> {
  for (const reference of references) {
    const hash = parseCasRef(reference)
    if (await cas.get(hash, 'public') === null) throw new MissingDependencyError(hash, 'cas')
  }
}

export function validateContinuationDefinition(value: unknown): ContinuationDefinition {
  const v = record(value, ['format', 'logId', 'topic', 'incarnation', 'revision', 'fn', 'inputs', 'quantumWork', 'clock'])
  if (v.format !== CONTINUATION_DEFINITION_FORMAT || typeof v.logId !== 'string' || !HEX.test(v.logId) ||
      typeof v.incarnation !== 'string' || !HEX.test(v.incarnation) || typeof v.topic !== 'string' ||
      v.topic.length < 1 || v.topic.length > 256 || !/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/u.test(v.topic)) invalid('IDENTITY')
  const quantumWork = sequence(v.quantumWork)
  if (quantumWork === 0) invalid('QUANTUM')
  const c = record(v.clock, ['epochNanoseconds', 'nanosecondsPerWorkUnit'])
  const clock = { epochNanoseconds: counter(c.epochNanoseconds), nanosecondsPerWorkUnit: counter(c.nanosecondsPerWorkUnit) }
  if (clock.nanosecondsPerWorkUnit === '0') invalid('CLOCK')
  if (!Array.isArray(v.inputs) || v.inputs.length > 128) invalid('INPUTS')
  let previous = ''
  const inputs = v.inputs.map(item => {
    const i = record(item, ['name', 'ref'])
    if (typeof i.name !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/u.test(i.name) || i.name <= previous) invalid('INPUTS')
    previous = i.name
    return Object.freeze({ name: i.name, ref: ref(i.ref) })
  })
  const result: ContinuationDefinition = {
    format: CONTINUATION_DEFINITION_FORMAT, logId: v.logId, topic: v.topic, incarnation: v.incarnation,
    revision: ref(v.revision), fn: ref(v.fn), inputs: Object.freeze(inputs), quantumWork, clock: Object.freeze(clock),
  }
  encoded(json(result))
  return Object.freeze(result)
}

export function continuationDefinitionRef(definition: ContinuationDefinition): string {
  const value = json(validateContinuationDefinition(definition))
  return casRef(computeCasHash(encoded(value), links(value)))
}

export async function putContinuationDefinition(cas: ContentAddressedStore, definition: ContinuationDefinition): Promise<string> {
  const value = json(validateContinuationDefinition(definition))
  await requirePublicNodes(cas, links(value).map(casRef))
  return casRef(await cas.put(encoded(value), links(value), 'public'))
}

function validateSeed(value: unknown): ContinuationSeed {
  const v = record(value, ['format', 'definition', 'sequence', 'stateRef', 'status', 'authorityRef'])
  if (v.format !== CONTINUATION_SEED_FORMAT) invalid('SEED')
  return { format: CONTINUATION_SEED_FORMAT, definition: ref(v.definition), sequence: sequence(v.sequence),
    stateRef: ref(v.stateRef), status: status(v.status), authorityRef: ref(v.authorityRef) }
}

/** Storing a seed makes no assertion about its authority. open() requires the existing owner's policy. */
export async function putContinuationSeed(cas: ContentAddressedStore, seed: ContinuationSeed): Promise<string> {
  const value = json(validateSeed(seed))
  await requirePublicNodes(cas, links(value).map(casRef))
  return casRef(await cas.put(encoded(value), links(value), 'public'))
}

const OUTPUT_FIELDS = ['format', 'definition', 'predecessor', 'sequence', 'stateRef', 'status', 'intentionsRef']
function output(value: unknown, predecessor: ContinuationFrontier, definition: string): ContinuationOutput {
  const v = record(value, OUTPUT_FIELDS)
  if (v.format !== CONTINUATION_OUTPUT_FORMAT || v.definition !== definition || v.predecessor !== predecessor.ref ||
      sequence(v.sequence) !== predecessor.sequence + 1) invalid('OUTPUT_BINDING')
  return { format: CONTINUATION_OUTPUT_FORMAT, definition, predecessor: predecessor.ref, sequence: sequence(v.sequence),
    stateRef: ref(v.stateRef), status: status(v.status), intentionsRef: v.intentionsRef === null ? null : ref(v.intentionsRef) }
}

async function read(cas: ContentAddressedStore, reference: string, definition = false): Promise<unknown> {
  const hash = parseCasRef(ref(reference))
  const node = await cas.get(hash, 'public')
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  if (node.bytes.length > MAX_METADATA_BYTES || node.links.length > 132) invalid('METADATA_LIMIT')
  let value: JsonValue
  try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)) as JsonValue }
  catch { return invalid('ENCODING') }
  // Schema validation precedes recursive canonical encoding/link extraction.
  if (definition) validateContinuationDefinition(value)
  else if (value !== null && typeof value === 'object' && !Array.isArray(value) &&
      (value as Record<string, unknown>).format === CONTINUATION_SEED_FORMAT) validateSeed(value)
  else {
    const v = record(value, [...OUTPUT_FIELDS, 'derivationHash', 'outputRef', 'readsRef'])
    if (v.format !== CONTINUATION_STEP_FORMAT || typeof v.derivationHash !== 'string' || !HEX.test(v.derivationHash)) invalid('STEP')
    ref(v.definition); ref(v.predecessor); sequence(v.sequence); ref(v.stateRef); status(v.status)
    if (v.intentionsRef !== null) ref(v.intentionsRef)
    ref(v.outputRef); ref(v.readsRef)
  }
  if (!equalBytes(node.bytes, encoded(value)) || canonicalJson([...node.links].sort()) !== canonicalJson(links(value))) invalid('ENCODING')
  return value
}

/** Construct the exact request a reducer and a background verifier both use. Context is fully captured. */
export function continuationRequest(definition: ContinuationDefinition, predecessor: ContinuationFrontier): DeriveRequest {
  const d = validateContinuationDefinition(definition)
  ref(predecessor.ref); ref(predecessor.stateRef); sequence(predecessor.sequence)
  if (status(predecessor.status) !== 'runnable') invalid('NOT_RUNNABLE')
  const next = sequence(predecessor.sequence + 1)
  const workFrom = BigInt(predecessor.sequence) * BigInt(d.quantumWork)
  const workTo = BigInt(next) * BigInt(d.quantumWork)
  const time = BigInt(d.clock.epochNanoseconds) + workFrom * BigInt(d.clock.nanosecondsPerWorkUnit)
  if (workTo > MAX_COUNTER || time > MAX_COUNTER) invalid('COUNTER')
  return {
    fn: d.fn,
    inputs: { format: 'chronolog-continuation-request/v1', definition: continuationDefinitionRef(d),
      revision: d.revision, inputs: d.inputs as unknown as JsonValue, incarnation: d.incarnation,
      predecessor: predecessor.ref, stateRef: predecessor.stateRef, sequence: next,
      workFrom: workFrom.toString(), workTo: workTo.toString(), logicalTimeNanoseconds: time.toString() },
    context: null,
  }
}

/** The step as the chain keeps it. */
function continuationStepNode(result: ContinuationOutput, answer: DerivationAnswer): { bytes: Uint8Array; links: string[] } {
  const step: ContinuationStep = { ...result, format: CONTINUATION_STEP_FORMAT,
    derivationHash: answer.keys.drvHash, outputRef: answer.outputRoot, readsRef: answer.readsRoot }
  const value = json(step)
  return { bytes: encoded(value), links: links(value) }
}

/**
 * One finite, independently verified tail, starting at an explicitly accepted checkpoint.
 * CAS is a cache of pure computation, not a second application/effect journal. Received chains
 * and signatures never establish their own seed authority. Private graphs remain unsupported.
 */
export class ContinuationChain {
  readonly definition: ContinuationDefinition
  readonly definitionRef: string
  readonly #cas: ContentAddressedStore
  readonly #table: DerivationTable
  #frontier: ContinuationFrontier
  #busy = false

  private constructor(cas: ContentAddressedStore, table: DerivationTable, definition: ContinuationDefinition, seed: ContinuationFrontier) {
    this.#cas = cas; this.#table = table; this.definition = definition
    this.definitionRef = continuationDefinitionRef(definition); this.#frontier = seed
    Object.freeze(this)
  }

  static async open(options: {
    readonly cas: ContentAddressedStore
    readonly table: DerivationTable
    readonly definition: ContinuationDefinition
    readonly seedRef: string
    /** Consult the application's existing accepted checkpoint/seed. Never accept a downloaded claim here. */
    readonly acceptSeed: (seed: Readonly<ContinuationSeed>, definition: Readonly<ContinuationDefinition>) => Promise<boolean>
  }): Promise<ContinuationChain> {
    const { cas, table, acceptSeed } = options
    const seedRef = ref(options.seedRef)
    const definition = validateContinuationDefinition(options.definition)
    if (table.partition !== 'public' || table.cas !== cas) invalid('PUBLIC_SCOPE_REQUIRED')
    if (table.logId !== null && table.logId !== definition.logId) invalid('LOG_BINDING')
    const seed = Object.freeze(validateSeed(await read(cas, seedRef)))
    if (seed.definition !== continuationDefinitionRef(definition)) invalid('SEED_BINDING')
    if (!await acceptSeed(seed, definition)) invalid('SEED_UNAUTHORIZED')
    await putContinuationDefinition(cas, definition)
    await requirePublicNodes(cas, [seed.stateRef, seed.authorityRef])
    return new ContinuationChain(cas, table, definition,
      Object.freeze({ ref: seedRef, sequence: seed.sequence, stateRef: seed.stateRef, status: seed.status }))
  }

  get frontier(): ContinuationFrontier { return { ...this.#frontier } }

  #view(target: number, transitions: number): ContinuationView {
    return { ...this.#frontier, definition: this.definitionRef, target, transitions,
      pending: this.#frontier.sequence < target && this.#frontier.status === 'runnable' }
  }

  async #next(predecessor: ContinuationFrontier): Promise<ContinuationFrontier> {
    const request = continuationRequest(this.definition, predecessor)
    const answer = await this.#table.verifyRequest(request)
    if (answer === undefined || answer.basis !== 'executed') invalid('VERIFICATION_REQUIRED')
    const result = output(answer.output, predecessor, this.definitionRef)
    await requirePublicNodes(this.#cas, [answer.outputRoot, answer.readsRoot, result.stateRef,
      ...(result.intentionsRef === null ? [] : [result.intentionsRef])])
    const node = continuationStepNode(result, answer)
    return Object.freeze({ ref: casRef(await this.#cas.put(node.bytes, node.links, 'public')), sequence: result.sequence, stateRef: result.stateRef, status: result.status })
  }

  /** A finite view. A waiting/terminal machine stops immediately; an endless one returns pending. */
  async advance(options: { readonly target: number; readonly maxTransitions: number; readonly signal?: AbortSignal }): Promise<ContinuationView> {
    const target = sequence(options.target), maximum = sequence(options.maxTransitions)
    const signal = options.signal
    if (maximum < 1 || maximum > MAX_CONTINUATION_STEPS_PER_CALL) invalid('BUDGET')
    if (target < this.#frontier.sequence) invalid('PAST_FRONTIER')
    if (this.#busy) invalid('BUSY')
    this.#busy = true
    try {
      let transitions = 0
      while (this.#frontier.sequence < target && this.#frontier.status === 'runnable' && transitions < maximum) {
        signal?.throwIfAborted()
        const next = await this.#next(this.#frontier)
        signal?.throwIfAborted()
        this.#frontier = next; transitions++
      }
      return this.#view(target, transitions)
    } finally { this.#busy = false }
  }

  /**
   * Verify a received finite tail from the current accepted frontier. Entire adoption is atomic;
   * a missing node, forged interior step, wrong cut or failed run leaves the predecessor intact.
   * Long tails require a closer accepted checkpoint or bounded intermediate frontier requests.
   */
  async verifyCandidate(headRef: string, maxTransitions: number, signal?: AbortSignal): Promise<ContinuationFrontier> {
    ref(headRef)
    if (!Number.isSafeInteger(maxTransitions) || maxTransitions < 1 || maxTransitions > MAX_CONTINUATION_STEPS_PER_CALL) invalid('BUDGET')
    if (this.#busy) invalid('BUSY')
    this.#busy = true
    try {
      const path: { ref: string; record: ContinuationStep }[] = []
      let cursor = headRef
      while (cursor !== this.#frontier.ref) {
        signal?.throwIfAborted()
        if (path.length >= maxTransitions) invalid('TAIL_LIMIT')
        const step = await read(this.#cas, cursor) as ContinuationStep
        if (step.format !== CONTINUATION_STEP_FORMAT || step.definition !== this.definitionRef ||
            step.sequence <= this.#frontier.sequence ||
            (path.length > 0 && step.sequence !== path[path.length - 1]!.record.sequence - 1)) invalid('CANDIDATE_BINDING')
        path.push({ ref: cursor, record: step }); cursor = step.predecessor
      }
      let frontier = this.#frontier
      for (const candidate of path.reverse()) {
        signal?.throwIfAborted()
        if (candidate.record.sequence !== frontier.sequence + 1) invalid('CANDIDATE_BINDING')
        const next = await this.#next(frontier)
        if (next.ref !== candidate.ref) invalid('CANDIDATE_MISMATCH')
        frontier = next
      }
      signal?.throwIfAborted()
      this.#frontier = frontier
      return this.frontier
    } finally { this.#busy = false }
  }

  /**
   * Goes on by slices that were proved, without running anything (docs/WASM_NATIVE_JOBS.md). The definition's `fn` is the job's module, its input `job` what is asked of it (`putSlicedJob`), and its
   * work for one step what a slice may use. A step's state is the checkpoint that the runtime has there, so it can go on from it. `holds` throws if a run by this name isn't proved. All slices or none.
   */
  async advanceFromSlices(job: SlicedJob, slices: readonly ToldSlice[], holds: (run: Uint8Array, index: number) => Promise<void>): Promise<ContinuationFrontier> {
    if (slices.length < 1 || slices.length > MAX_CONTINUATION_STEPS_PER_CALL) invalid('BUDGET')
    if (this.#busy) invalid('BUSY')
    this.#busy = true
    try {
      const { fn, inputs, quantumWork } = this.definition, cas = this.#cas, asked = await putSlicedJob(cas, job)
      if (fn !== job.module || !inputs.some(i => i.name === 'job' && i.ref === asked)) invalid('JOB_BINDING')
      let frontier = this.#frontier, state = frontier.stateRef === asked ? null : await readJobState(cas, job, frontier.stateRef)
      if ((state?.slices ?? 0) !== frontier.sequence || (state === null && frontier.stateRef !== asked)) invalid('JOB_STATE')
      for (const [i, told] of slices.entries()) {
        if (frontier.status !== 'runnable') invalid('NOT_RUNNABLE')
        if (told.quantumFuel !== quantumWork) invalid('QUANTUM')
        const { run, done, state: next } = jobSlice(job, state, told)
        await holds(run.run, i)
        const stateRef = next === null ? await putJobEnd(cas, asked, told, done) : await putJobState(cas, job, next, quantumWork)
        const step: ContinuationStep = {
          format: CONTINUATION_STEP_FORMAT, definition: this.definitionRef, predecessor: frontier.ref, sequence: done.slices, stateRef, status: next === null ? 'terminated' : 'runnable',
          intentionsRef: null, derivationHash: bytesToHex(run.run), outputRef: stateRef, readsRef: asked,
        }
        frontier = Object.freeze({ ref: casRef(await cas.put(encoded(json(step)), links(json(step)), 'public')), sequence: step.sequence, stateRef, status: step.status })
        state = next
      }
      this.#frontier = frontier
      return this.frontier
    } finally { this.#busy = false }
  }

  /**
   * Advance this chain's frontier directly from a verified SP1 recursive multi-quantum chain proof
   * (`WasiProcessChainProof`) without re-executing a single Wasm instruction.
   */
  async advanceFromSp1Chain(options: {
    readonly chainProof: WasiProcessChainProof
    readonly endCheckpoint: Uint8Array
    readonly stdin?: readonly Uint8Array[]
    readonly intentionsRef?: string | null
    readonly trustedStepVks?: ReadonlySet<string>
    readonly trustedAggregatorVks?: ReadonlySet<string>
    readonly expectedSteps?: number
    readonly expectedFuelUsed?: number
    readonly fuel?: FuelMeter
  }): Promise<ContinuationSp1AdvanceResult> {
    if (this.#busy) invalid('BUSY')
    this.#busy = true
    try {
      const advanced = await advanceContinuationFromSp1Chain(this.#cas, {
        definition: this.definition,
        frontier: this.#frontier,
        chainProof: options.chainProof,
        endCheckpoint: options.endCheckpoint,
        ...(options.stdin === undefined ? {} : { stdin: options.stdin }),
        ...(options.intentionsRef === undefined ? {} : { intentionsRef: options.intentionsRef }),
        ...(options.trustedStepVks === undefined ? {} : { trustedStepVks: options.trustedStepVks }),
        ...(options.trustedAggregatorVks === undefined ? {} : { trustedAggregatorVks: options.trustedAggregatorVks }),
        ...(options.expectedSteps === undefined ? {} : { expectedSteps: options.expectedSteps }),
        ...(options.expectedFuelUsed === undefined ? {} : { expectedFuelUsed: options.expectedFuelUsed }),
        ...(options.fuel === undefined ? {} : { fuel: options.fuel }),
      })
      this.#frontier = Object.freeze({
        ref: advanced.ref,
        sequence: advanced.sequence,
        stateRef: advanced.stateRef,
        status: advanced.status,
      })
      return advanced
    } finally { this.#busy = false }
  }
}

const SP1_STATE_FIELDS = ['format', 'module', 'maxMemoryBytes', 'stepIndex', 'ramRoot', 'checkpointRoot', 'status'] as const

export function validateContinuationSp1State(value: unknown): ContinuationSp1State {
  const v = record(value, SP1_STATE_FIELDS)
  if (v.format !== CONTINUATION_SP1_STATE_FORMAT) invalid('SP1_STATE')
  const maxMemoryBytes = v.maxMemoryBytes
  if (typeof maxMemoryBytes !== 'number' || !Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes <= 0) invalid('SP1_STATE')
  if (typeof v.ramRoot !== 'string' || !HEX.test(v.ramRoot) ||
      typeof v.checkpointRoot !== 'string' || !HEX.test(v.checkpointRoot)) invalid('SP1_STATE')
  const state: ContinuationSp1State = {
    format: CONTINUATION_SP1_STATE_FORMAT,
    module: ref(v.module),
    maxMemoryBytes,
    stepIndex: sequence(v.stepIndex),
    ramRoot: v.ramRoot,
    checkpointRoot: v.checkpointRoot,
    status: status(v.status),
  }
  encoded(json(state))
  return Object.freeze(state)
}

/** Store a canonical `chronolog-continuation-sp1-state/v1` state commitment node in CAS. */
export async function putContinuationSp1State(
  cas: ContentAddressedStore,
  state: ContinuationSp1State,
  partition: CasPartition = 'public',
): Promise<string> {
  const value = json(validateContinuationSp1State(state))
  return casRef(await cas.put(encoded(value), links(value), partition))
}

/** Read and canonically validate a `chronolog-continuation-sp1-state/v1` state commitment from CAS. */
export async function readContinuationSp1State(
  cas: ContentAddressedStore,
  reference: string,
  partition: CasPartition = 'public',
): Promise<ContinuationSp1State> {
  const hash = parseCasRef(ref(reference))
  const node = await cas.get(hash, partition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  if (node.bytes.length > MAX_METADATA_BYTES || node.links.length > 4) invalid('METADATA_LIMIT')
  let parsed: JsonValue
  try { parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)) as JsonValue }
  catch { return invalid('ENCODING') }
  const state = validateContinuationSp1State(parsed)
  if (!equalBytes(node.bytes, encoded(parsed)) || canonicalJson([...node.links].sort()) !== canonicalJson(links(parsed))) {
    invalid('ENCODING')
  }
  return state
}

/** Whether a program goes on after a checkpoint with this root. Both guests write a magic, a version and the memory's length, 16 bytes, then flags. */
function checkpointStatus(checkpoint: Uint8Array, root: string): ContinuationStatus {
  if (checkpoint.length < 17 || quantumCheckpointRoot(checkpoint) !== root) invalid('SP1_CHECKPOINT_MISMATCH')
  return (checkpoint[16]! & 2) !== 0 ? 'terminated' : 'runnable'
}

/** Whether the steps are those that the definition asks for: each may take its `quantumWork`, and has the input that the caller gave. */
function assertSp1Work(definition: ContinuationDefinition, statement: WasiProcessChainStatement, stdin: readonly Uint8Array[] = []): void {
  // The steps' files aren't checked against the definition's, so it may have none
  if (definition.inputs.length > 0) invalid('SP1_INPUTS')
  if (statement.maxStepFuel !== definition.quantumWork) invalid('SP1_WORK_MISMATCH')
  if (stdin.length > statement.stepsCount ||
    statement.inputDigests.some((digest, i) => digest !== quantumInputDigest(stdin[i] ?? new Uint8Array()))) invalid('SP1_INPUT_MISMATCH')
}

/**
 * Verify a `WasiProcessChainProof` against exact `fromState` (`startRamRoot`, `startCheckpointRoot`,
 * `fromStep`) and `toState` (`endRamRoot`, `endCheckpointRoot`, `toStep = toState.stepIndex - 1`),
 * checking `module` and `maxMemoryBytes` parity across both states and the verified chain journal.
 */
export async function verifyContinuationSp1ChainProof(
  cas: ContentAddressedStore,
  params: VerifyContinuationSp1ChainParams,
): Promise<VerifiedContinuationSp1Chain> {
  validateContinuationDefinition(params.definition)
  const partition = params.partition ?? 'public'
  const fromState = await readContinuationSp1State(cas, params.fromStateRef, partition)
  const toState = await readContinuationSp1State(cas, params.toStateRef, partition)
  if (fromState.status !== 'runnable') invalid('NOT_RUNNABLE')
  if (fromState.module !== toState.module || fromState.maxMemoryBytes !== toState.maxMemoryBytes) {
    invalid('SP1_STATE_MISMATCH')
  }
  if (toState.stepIndex <= fromState.stepIndex) invalid('SP1_STEP_MISMATCH')
  const steps = toState.stepIndex - fromState.stepIndex
  if (params.expectedSteps !== undefined && steps !== params.expectedSteps) invalid('SP1_STEP_MISMATCH')

  const statement = await verifyWasiProcessChainProof(cas, params.chainProof, {
    ...(params.fuel === undefined ? {} : { fuel: params.fuel }),
    ...(params.trustedStepVks === undefined ? {} : { trustedStepVks: params.trustedStepVks }),
    ...(params.trustedAggregatorVks === undefined ? {} : { trustedAggregatorVks: params.trustedAggregatorVks }),
    expect: {
      module: fromState.module,
      startRamRoot: fromState.ramRoot,
      endRamRoot: toState.ramRoot,
      startCheckpointRoot: fromState.checkpointRoot,
      endCheckpointRoot: toState.checkpointRoot,
      fromStep: fromState.stepIndex,
      toStep: toState.stepIndex - 1,
    },
  })
  if (statement.maxMemoryBytes !== fromState.maxMemoryBytes) invalid('SP1_STATE_MISMATCH')
  if (statement.stepsCount !== steps) invalid('SP1_STEP_MISMATCH')
  assertSp1Work(params.definition, statement, params.stdin)
  if (toState.status !== checkpointStatus(params.endCheckpoint, statement.endCheckpointRoot)) invalid('SP1_STATE_MISMATCH')
  if (params.expectedFuelUsed !== undefined && statement.totalFuelUsed !== params.expectedFuelUsed) {
    invalid('SP1_FUEL_MISMATCH')
  }
  return Object.freeze({ statement, fromState, toState })
}

/**
 * Verify a `WasiProcessChainProof`, check that `fromState` matches the current frontier's
 * `stateRef` and `sequence`, persist the verified `toState` and canonical `ContinuationStep`
 * in CAS, and return the advanced `ContinuationFrontier` without re-executing a single Wasm instruction.
 */
export async function advanceContinuationFromSp1Chain(
  cas: ContentAddressedStore,
  params: AdvanceContinuationFromSp1ChainParams,
): Promise<ContinuationSp1AdvanceResult> {
  const definition = validateContinuationDefinition(params.definition)
  const definitionRef = continuationDefinitionRef(definition)
  const frontierRef = ref(params.frontier.ref)
  const frontierStateRef = ref(params.frontier.stateRef)
  const frontierSequence = sequence(params.frontier.sequence)
  const frontierStatus = status(params.frontier.status)
  if (frontierStatus !== 'runnable') invalid('NOT_RUNNABLE')
  if (params.fromStateRef !== undefined && ref(params.fromStateRef) !== frontierStateRef) {
    invalid('SP1_STATE_MISMATCH')
  }
  const partition = params.partition ?? 'public'
  const fromState = await readContinuationSp1State(cas, frontierStateRef, partition)
  if (fromState.status !== 'runnable') invalid('NOT_RUNNABLE')
  if (fromState.stepIndex !== frontierSequence) invalid('SP1_STEP_MISMATCH')

  const statement = await verifyWasiProcessChainProof(cas, params.chainProof, {
    ...(params.fuel === undefined ? {} : { fuel: params.fuel }),
    ...(params.trustedStepVks === undefined ? {} : { trustedStepVks: params.trustedStepVks }),
    ...(params.trustedAggregatorVks === undefined ? {} : { trustedAggregatorVks: params.trustedAggregatorVks }),
    expect: {
      module: fromState.module,
      startRamRoot: fromState.ramRoot,
      startCheckpointRoot: fromState.checkpointRoot,
      fromStep: fromState.stepIndex,
    },
  })
  if (statement.maxMemoryBytes !== fromState.maxMemoryBytes) invalid('SP1_STATE_MISMATCH')
  if (params.expectedSteps !== undefined && statement.stepsCount !== params.expectedSteps) {
    invalid('SP1_STEP_MISMATCH')
  }
  if (params.expectedFuelUsed !== undefined && statement.totalFuelUsed !== params.expectedFuelUsed) {
    invalid('SP1_FUEL_MISMATCH')
  }

  assertSp1Work(definition, statement, params.stdin)

  const nextSequence = sequence(statement.toStep + 1)
  if (nextSequence !== fromState.stepIndex + statement.stepsCount) invalid('SP1_STEP_MISMATCH')
  const toStatus = checkpointStatus(params.endCheckpoint, statement.endCheckpointRoot)
  const intentionsRef = params.intentionsRef === undefined || params.intentionsRef === null
    ? null
    : ref(params.intentionsRef)

  const toState: ContinuationSp1State = Object.freeze({
    format: CONTINUATION_SP1_STATE_FORMAT,
    module: statement.module,
    maxMemoryBytes: statement.maxMemoryBytes,
    stepIndex: nextSequence,
    ramRoot: statement.endRamRoot,
    checkpointRoot: statement.endCheckpointRoot,
    status: toStatus,
  })
  const toStateRef = await putContinuationSp1State(cas, toState, partition)

  const step: ContinuationStep = Object.freeze({
    format: CONTINUATION_STEP_FORMAT,
    definition: definitionRef,
    predecessor: frontierRef,
    sequence: nextSequence,
    stateRef: toStateRef,
    status: toStatus,
    intentionsRef,
    derivationHash: parseCasRef(params.chainProof.chainJournalRef),
    outputRef: params.chainProof.receiptRef,
    readsRef: params.chainProof.chainJournalRef,
  })
  const stepValue = json(step)
  const stepRef = casRef(await cas.put(encoded(stepValue), links(stepValue), partition))

  return Object.freeze({
    ref: stepRef,
    sequence: nextSequence,
    stateRef: toStateRef,
    status: toStatus,
    definition: definitionRef,
    stepsAdvanced: statement.stepsCount,
    fuelUsed: statement.totalFuelUsed,
    state: toState,
    statement,
    step,
  })
}

/** One fair, finite round over already discovered obligations. No log operation is authored. */
export async function advanceContinuationRound(
  chains: readonly ContinuationChain[],
  options: { readonly cursor: number; readonly maxTransitions: number; readonly signal?: AbortSignal },
): Promise<{ readonly cursor: number; readonly advanced: number; readonly views: readonly ContinuationView[] }> {
  const length = chains.length, maximum = options.maxTransitions, signal = options.signal, start = options.cursor
  if (!Number.isSafeInteger(length) || length < 0 || length > 1024 || !Number.isSafeInteger(start) || start < 0 ||
      !Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_CONTINUATION_STEPS_PER_CALL) invalid('BUDGET')
  const captured: ContinuationChain[] = []
  for (let i = 0; i < length; i++) captured.push(chains[i]!)
  if (new Set(captured).size !== length) invalid('DUPLICATE_CHAIN')
  const views: ContinuationView[] = []
  let cursor = length === 0 ? 0 : start % length, advanced = 0
  for (let visited = 0; visited < length && advanced < maximum; visited++) {
    signal?.throwIfAborted()
    const chain = captured[cursor]!
    cursor = (cursor + 1) % length
    const frontier = chain.frontier
    if (frontier.status !== 'runnable') continue
    const view = await chain.advance({ target: frontier.sequence + 1, maxTransitions: 1,
      ...(signal === undefined ? {} : { signal }) })
    views.push(view); advanced += view.transitions
  }
  return { cursor, advanced, views }
}
