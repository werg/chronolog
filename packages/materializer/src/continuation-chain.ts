import { equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, contentResourceHashes, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import type { DeriveRequest } from './derive-bridge.js'
import type { DerivationAnswer, DerivationTable } from './derivation-table.js'
import { MissingDependencyError } from './sandbox-errors.js'

export const CONTINUATION_DEFINITION_FORMAT = 'chronolog-continuation-definition/v1'
export const CONTINUATION_SEED_FORMAT = 'chronolog-continuation-seed/v1'
export const CONTINUATION_OUTPUT_FORMAT = 'chronolog-continuation-output/v1'
export const CONTINUATION_STEP_FORMAT = 'chronolog-continuation-step/v1'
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
const json = (value: ContinuationDefinition | ContinuationSeed | ContinuationStep): JsonValue => value as unknown as JsonValue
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

/**
 * Internal adapter gate. Reconstruct the entire request from the actual public records.
 * A seed still needs the adapter's explicit authority check. Subsequent steps require
 * execution by this table, including when a peer has supplied a signed candidate tail.
 */
export async function prepareContinuation(
  cas: ContentAddressedStore, request: DeriveRequest, logId: string | null | undefined, executedSteps: ReadonlySet<string>,
  maxReplaySteps = 0,
): Promise<{
  readonly definition: string
  readonly predecessor: ContinuationFrontier
  readonly inputs: JsonValue
  readonly replay: readonly { readonly ref: string; readonly request: DeriveRequest }[]
}> {
  if (request.context !== null) invalid('CONTEXT')
  const v = record(request.inputs, ['format', 'definition', 'revision', 'inputs', 'incarnation', 'predecessor', 'stateRef',
    'sequence', 'workFrom', 'workTo', 'logicalTimeNanoseconds'])
  if (v.format !== 'chronolog-continuation-request/v1') invalid('REQUEST')
  const definition = ref(v.definition), predecessorRef = ref(v.predecessor)
  const d = validateContinuationDefinition(await read(cas, definition, true))
  if (d.fn !== request.fn || (logId != null && d.logId !== logId)) invalid('REQUEST_BINDING')
  const parent = await read(cas, predecessorRef) as ContinuationSeed | ContinuationStep
  if (parent.definition !== definition) invalid('PREDECESSOR_BINDING')
  const predecessor = { ref: predecessorRef, sequence: parent.sequence, status: parent.status, stateRef: parent.stateRef }
  const expected = continuationRequest(d, predecessor)
  if (canonicalJson(expected.inputs) !== canonicalJson(request.inputs)) invalid('REQUEST_BINDING')
  // A checkpoint restores the application state, not this table's execution history.
  // Bound the entire missing tail and check its shape before starting any guest.
  const replay: { ref: string; request: DeriveRequest }[] = []
  let cursor = predecessorRef, step = parent
  while (step.format === CONTINUATION_STEP_FORMAT && !executedSteps.has(cursor)) {
    if (maxReplaySteps === 0) invalid('PREDECESSOR_UNVERIFIED')
    if (replay.length >= maxReplaySteps) invalid('TAIL_LIMIT')
    const prev = await read(cas, step.predecessor) as ContinuationSeed | ContinuationStep
    if (prev.definition !== definition || prev.sequence + 1 !== step.sequence) invalid('PREDECESSOR_BINDING')
    replay.push({ ref: cursor, request: continuationRequest(d, { ref: step.predecessor, sequence: prev.sequence,
      status: prev.status, stateRef: prev.stateRef }) })
    cursor = step.predecessor
    step = prev
  }
  await requirePublicNodes(cas, [d.revision, ...d.inputs.map(i => i.ref), parent.stateRef,
    ...(parent.format === CONTINUATION_SEED_FORMAT ? [parent.authorityRef] : [])])
  return { definition, predecessor, inputs: Object.freeze(expected.inputs), replay: replay.reverse() }
}

/** The pinned implementation returns an exact bound answer with locally available public roots. */
export async function checkedContinuationOutput(
  cas: ContentAddressedStore, value: JsonValue, prepared: Awaited<ReturnType<typeof prepareContinuation>>,
): Promise<JsonValue> {
  const result = output(value, prepared.predecessor, prepared.definition)
  await requirePublicNodes(cas, [result.stateRef, ...(result.intentionsRef === null ? [] : [result.intentionsRef])])
  return Object.freeze(result)
}

/** Shared byte identity for local execution admission and the step actually published by the chain. */
export function continuationStepNode(result: ContinuationOutput, answer: DerivationAnswer): { bytes: Uint8Array; links: string[] } {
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
    let root = answer.continuationStepRef
    if (root === undefined || await this.#cas.get(parseCasRef(root), 'public') === null) {
      const node = continuationStepNode(result, answer)
      root = casRef(await this.#cas.put(node.bytes, node.links, 'public'))
    }
    return Object.freeze({ ref: root, sequence: result.sequence, stateRef: result.stateRef, status: result.status })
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
