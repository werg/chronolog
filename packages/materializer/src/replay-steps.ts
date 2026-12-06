import { sandboxOptionsOf } from './sandbox-options.js'
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { decodeRecord, encodeRecord } from '@chronolog/authority'
import { type ReplayPartition, compareOperationOrder, decodeLogGenesis, isSigningPublicKeyHex, type ComputationResult } from '@chronolog/protocol'
import { casRef, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { TopicKernel, compareInputOrder, type KernelOperationInput } from './kernel.js'
import { putReplayHistory, readReplayHistory, readReplayHistoryIndex, replayHistoryHas, replayHistoryHeader, type ReplayHistoryEntry } from './history.js'
import type { KernelMaterializedCache } from './materialized-cache.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { createReplayCheckpoint, putReplayState, readReplayDerivationShape, readReplayOutputCut, readReplayState } from './replay-derivation.js'

/**
 * Step commitments for replay derivations (`chronolog-replay-steps/v1`).
 *
 * A claimer splits the ops a replay derivation replays into chunks of `every` ops in canonical
 * order and commits to the state after each chunk: leaf `i` is a `chronolog-replay-step/v1`
 * record (cumulative op count, the order key of its last op, the state root, the state itself as
 * a `chronolog-replay-state/v2` cut, and the chunk's ops as a history root). Leaf 0 is the
 * derivation's pre-state. The steps record commits to a binary Merkle root over the leaves' CAS
 * hashes and is named by the claim (`payload.steps`).
 *
 * A dishonest final state implies a first step `i` whose leaf does not follow from leaf `i - 1`.
 * Anyone proves it without interaction: `verifyReplayStep` checks both leaves against the root
 * and re-executes that one chunk from leaf `i - 1`'s state. No step needs any other history.
 */
export const REPLAY_STEPS_FORMAT = 'chronolog-replay-steps/v1'
export const REPLAY_STEP_FORMAT = 'chronolog-replay-step/v1'
/** Most ops a step may replay (the bound on one-step verification work). */
export const MAX_STEP_OPS = 4096

export interface ReplayStepLeaf {
  readonly format: typeof REPLAY_STEP_FORMAT
  readonly index: number
  /** Ops replayed through this leaf (cumulative). */
  readonly count: number
  /** Order key of the chunk's last op: `[authorTimestampMs (decimal), author, opId]`; null on leaf 0. */
  readonly last: readonly [string, string, string] | null
  readonly stateRoot: string
  /** `chronolog-replay-state/v2` cut after this chunk (the kind a replay output names). */
  readonly state: string
  /** History root of the chunk's ops; null on leaf 0. */
  readonly chunk: string | null
}

export interface ReplayStepsRecord {
  readonly format: typeof REPLAY_STEPS_FORMAT
  readonly drvRef: string
  readonly outputRef: string
  readonly every: number
  /** Number of leaves (chunks + 1). */
  readonly n: number
  /** Merkle root (hex) over the leaves' CAS hashes. */
  readonly root: string
  /** A `chronolog-replay-step-list/v1` record listing every leaf (for challengers; provers send paths). */
  readonly leaves: string
}

/** A leaf and its Merkle path (sibling hashes bottom-up; null where the node was promoted). */
export interface ReplayStepLeafProof {
  readonly ref: string
  readonly path: readonly (string | null)[]
}

/** A first-divergence proof: leaf `index - 1` (agreed) and leaf `index` (claimed to follow from it). */
export interface ReplayStepProof {
  readonly steps: string
  readonly index: number
  readonly prev: ReplayStepLeafProof
  readonly cur: ReplayStepLeafProof
  /**
   * An op of the derivation whose order falls inside leaf `index`'s range (after leaf `index - 1`'s
   * last op, before its own) but that its chunk leaves out: the claimer skipped it.
   */
  readonly omitted?: string
}

export type ReplayStepVerdict =
  /** The proof does not match the claim's step commitment: it says nothing about the claim. */
  | { readonly status: 'proof-invalid'; readonly reason: string }
  /** The step does not follow from the previous one (or a boundary is wrong): the claim is false. */
  | { readonly status: 'step-invalid'; readonly reason: string; readonly computedRoot?: string }
  /** The step follows from the previous one: the proof refutes nothing. */
  | { readonly status: 'step-valid'; readonly computedRoot: string }

const HEX32 = /^[0-9a-f]{64}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u

function node(left: string, right: string): string {
  const bytes = new Uint8Array(65)
  bytes[0] = 1
  bytes.set(hexToBytes(left), 1)
  bytes.set(hexToBytes(right), 33)
  return bytesToHex(sha256Sync(bytes))
}

/** Merkle root over leaf hashes (an odd node is promoted unchanged). */
export function stepsMerkleRoot(leaves: readonly string[]): string {
  if (leaves.length === 0) throw new Error('REPLAY_STEPS_EMPTY')
  let level = [...leaves]
  while (level.length > 1) {
    const next: string[] = []
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? node(level[i]!, level[i + 1]!) : level[i]!)
    level = next
  }
  return level[0]!
}

export function stepsMerklePath(leaves: readonly string[], index: number): (string | null)[] {
  const path: (string | null)[] = []
  let level = [...leaves], i = index
  while (level.length > 1) {
    const sibling = i % 2 === 0 ? i + 1 : i - 1
    path.push(sibling < level.length ? level[sibling]! : null)
    const next: string[] = []
    for (let k = 0; k < level.length; k += 2) next.push(k + 1 < level.length ? node(level[k]!, level[k + 1]!) : level[k]!)
    level = next
    i = Math.floor(i / 2)
  }
  return path
}

export function verifyStepsMerklePath(leaf: string, index: number, n: number, path: readonly (string | null)[], root: string): boolean {
  if (!Number.isSafeInteger(index) || index < 0 || index >= n || !HEX32.test(leaf)) return false
  let hash = leaf, i = index, width = n, depth = 0
  while (width > 1) {
    if (depth >= path.length) return false
    const sibling = path[depth]
    const hasSibling = (i % 2 === 0 ? i + 1 : i - 1) < width
    if (hasSibling !== (typeof sibling === 'string' && HEX32.test(sibling))) return false
    if (hasSibling) hash = i % 2 === 0 ? node(hash, sibling!) : node(sibling!, hash)
    i = Math.floor(i / 2)
    width = Math.ceil(width / 2)
    depth++
  }
  return depth === path.length && hash === root
}

async function getRecord<T>(cas: ContentAddressedStore, ref: string, casPartition: CasPartition | 'any'): Promise<T> {
  const hash = parseCasRef(ref)
  const stored = await cas.get(hash, casPartition)
  if (stored === null) throw new MissingDependencyError(hash, 'cas')
  return decodeRecord<T>(stored.bytes)
}

function orderKey(input: KernelOperationInput): [string, string, string] {
  return [input.core.authorTimestampMs.toString(), bytesToHex(input.core.author), bytesToHex(input.opId)]
}

function compareKey(a: readonly [string, string, string], b: readonly [string, string, string]): number {
  return compareOperationOrder(
    { authorTimestampMs: BigInt(a[0]), author: hexToBytes(a[1]), opId: hexToBytes(a[2]) },
    { authorTimestampMs: BigInt(b[0]), author: hexToBytes(b[1]), opId: hexToBytes(b[2]) },
  )
}

export interface CreateReplayStepsOptions {
  readonly cas: ContentAddressedStore
  readonly derivation: ComputationResult
  /** Ops per step (default 256, at most MAX_STEP_OPS). */
  readonly every?: number
  readonly sandboxOptions?: QuickJsSandboxOptions
}

/** No witness for a separate history-admission policy replay exists in this bounded profile. */
function supportsKernelTransition(topics: Readonly<Record<string, unknown>>): boolean {
  const reducers = topics.$reducers as { readonly topics?: Readonly<Record<string, unknown>> } | undefined
  return !Object.hasOwn(topics, '$admission') && reducers?.topics?.$admission === undefined
}
function changesHistoryAdmission(inputs: readonly KernelOperationInput[]): boolean {
  return inputs.some(input => input.core.updates.some(update => update.topic === '$admission' || update.topic === '$reducers'))
}

/** The genesis state of a log (leaf 0 of a derivation without base), by replaying nothing. */
async function genesisState(cas: ContentAddressedStore, genesisBytes: Uint8Array, partition: ReplayPartition, sandboxOptions?: QuickJsSandboxOptions): Promise<KernelMaterializedCache> {
  const empty = await createReplayCheckpoint({
    genesis: genesisBytes, cas, inputs: [], signedOperation: () => Promise.resolve(null), partition,
    ...(sandboxOptions === undefined ? {} : { sandboxOptions }),
  })
  return empty.cache
}

/** Step a state through one chunk of ops; the state after it. */
async function step(
  cas: ContentAddressedStore, genesisBytes: Uint8Array, partition: ReplayPartition, pre: KernelMaterializedCache,
  chunk: readonly ReplayHistoryEntry[], sandboxOptions?: QuickJsSandboxOptions,
): Promise<KernelMaterializedCache> {
  const genesis = decodeLogGenesis(genesisBytes)
  return TopicKernel.evaluateTransition({ ...sandboxOptionsOf(sandboxOptions), genesis, cas, blindHostMode: partition === 'public' }, pre, chunk)

}

/**
 * Commit to the per-step states of a replay derivation (the claimer's side). Every leaf, its
 * state and its chunk land in `cas`; the result's `stepsRef` goes in the claim (`steps`).
 */
export async function createReplaySteps(options: CreateReplayStepsOptions): Promise<{ readonly stepsRef: string; readonly leaves: readonly string[] }> {
  const every = options.every ?? 256
  if (!Number.isSafeInteger(every) || every < 1 || every > MAX_STEP_OPS) throw new Error('REPLAY_STEPS_EVERY_INVALID')
  const { cas, derivation, sandboxOptions } = options
  const shape = await readReplayDerivationShape(cas, derivation.drvRef)
  if (!shape.openContext || !supportsKernelTransition(decodeLogGenesis(shape.genesisBytes).initialTopics) ||
      (shape.preState !== null && !supportsKernelTransition(shape.preState.topics))) throw new Error('REPLAY_STEPS_CONTEXT_UNSUPPORTED')
  const genesis = decodeLogGenesis(shape.genesisBytes)
  const ops = [...await readReplayHistory(cas, shape.operationsRef)].sort(compareInputOrder)
  if (changesHistoryAdmission(ops)) throw new Error('REPLAY_STEPS_CONTEXT_UNSUPPORTED')
  let state = shape.preState ?? await genesisState(cas, shape.genesisBytes, shape.partition, sandboxOptions)
  const leafRefs: string[] = []
  const putLeaf = async (leaf: Omit<ReplayStepLeaf, 'format'>): Promise<void> => {
    leafRefs.push(casRef(await cas.put(encodeRecord({ format: REPLAY_STEP_FORMAT, ...leaf }), [parseCasRef(leaf.state), ...(leaf.chunk === null ? [] : [parseCasRef(leaf.chunk)])], shape.casPartition)))
  }
  await putLeaf({ index: 0, count: 0, last: null, stateRoot: state.stateRoot, state: await putReplayState(cas, genesis, state, shape.partition, shape.casPartition), chunk: null })
  for (let start = 0; start < ops.length; start += every) {
    const chunk = ops.slice(start, start + every)
    state = await step(cas, shape.genesisBytes, shape.partition, state, chunk, sandboxOptions)
    await putLeaf({
      index: leafRefs.length, count: start + chunk.length, last: orderKey(chunk[chunk.length - 1]!), stateRoot: state.stateRoot,
      state: await putReplayState(cas, genesis, state, shape.partition, shape.casPartition),
      chunk: await putReplayHistory(cas, chunk, shape.casPartition),
    })
  }
  const output = await readReplayOutputCut(cas, derivation.outputRef)
  if (state.stateRoot !== output.stateRoot) throw new Error('REPLAY_STEPS_OUTPUT_MISMATCH')
  const hashes = leafRefs.map(ref => parseCasRef(ref))
  const leaves = casRef(await cas.put(encodeRecord({ format: 'chronolog-replay-step-list/v1', leaves: leafRefs }), hashes, shape.casPartition))
  const record: ReplayStepsRecord = {
    format: REPLAY_STEPS_FORMAT, drvRef: derivation.drvRef, outputRef: derivation.outputRef, every, n: leafRefs.length,
    root: stepsMerkleRoot(hashes), leaves,
  }
  const stepsRef = casRef(await cas.put(encodeRecord(record), [parseCasRef(derivation.drvRef), parseCasRef(leaves)], shape.casPartition))
  return { stepsRef, leaves: leafRefs }
}

/** Read a steps record and check its shape. */
export async function readReplaySteps(cas: ContentAddressedStore, stepsRef: string): Promise<ReplayStepsRecord> {
  const record = await getRecord<ReplayStepsRecord>(cas, stepsRef, 'any')
  if (record.format !== REPLAY_STEPS_FORMAT || Object.keys(record).length !== 7 || !CAS_REF.test(record.drvRef) || !CAS_REF.test(record.outputRef) ||
      !CAS_REF.test(record.leaves) || !Number.isSafeInteger(record.n) || record.n < 1 || !HEX32.test(record.root) ||
      !Number.isSafeInteger(record.every) || record.every < 1 || record.every > MAX_STEP_OPS) throw new Error('REPLAY_STEPS_INVALID')
  return record
}

/** Build the proof that step `index` of a steps record is wrong (the challenger's side). */
export async function replayStepProof(cas: ContentAddressedStore, stepsRef: string, index: number): Promise<ReplayStepProof> {
  const record = await readReplaySteps(cas, stepsRef)
  if (!Number.isSafeInteger(index) || index < 1 || index >= record.n) throw new Error('REPLAY_STEP_INDEX_INVALID')
  const list = await getRecord<{ readonly leaves: readonly string[] }>(cas, record.leaves, 'any')
  const hashes = list.leaves.map(ref => parseCasRef(ref))
  if (hashes.length !== record.n || stepsMerkleRoot(hashes) !== record.root) throw new Error('REPLAY_STEPS_INVALID')
  return {
    steps: stepsRef, index,
    prev: { ref: list.leaves[index - 1]!, path: stepsMerklePath(hashes, index - 1) },
    cur: { ref: list.leaves[index]!, path: stepsMerklePath(hashes, index) },
  }
}

/**
 * The first step at which a claimer's steps diverge from this replica's own (both made with the
 * same `every`), or null when they agree throughout.
 */
export async function findFirstDivergence(cas: ContentAddressedStore, claimedSteps: string, ownSteps: string): Promise<number | null> {
  const [claimed, own] = await Promise.all([readReplaySteps(cas, claimedSteps), readReplaySteps(cas, ownSteps)])
  if (claimed.drvRef !== own.drvRef || claimed.every !== own.every) throw new Error('REPLAY_STEPS_INCOMPARABLE')
  const [a, b] = await Promise.all([claimed, own].map(r => getRecord<{ readonly leaves: readonly string[] }>(cas, r.leaves, 'any')))
  const n = Math.max(claimed.n, own.n)
  for (let i = 0; i < n; i++) {
    const x = a!.leaves[i], y = b!.leaves[i]
    if (x === undefined || y === undefined) return Math.max(1, i)
    const [lx, ly] = await Promise.all([getRecord<ReplayStepLeaf>(cas, x, 'any'), getRecord<ReplayStepLeaf>(cas, y, 'any')])
    if (lx.stateRoot !== ly.stateRoot || lx.count !== ly.count || JSON.stringify(lx.last) !== JSON.stringify(ly.last)) return Math.max(1, i)
  }
  return null
}

function validLeaf(leaf: ReplayStepLeaf, index: number): boolean {
  return leaf !== null && typeof leaf === 'object' && leaf.format === REPLAY_STEP_FORMAT && Object.keys(leaf).length === 7 &&
    leaf.index === index && Number.isSafeInteger(leaf.count) && leaf.count >= 0 && HEX32.test(leaf.stateRoot) && CAS_REF.test(leaf.state) &&
    (index === 0
      ? leaf.last === null && leaf.chunk === null && leaf.count === 0
      : Array.isArray(leaf.last) && leaf.last.length === 3 && /^\d{1,20}$/u.test(leaf.last[0]) && isSigningPublicKeyHex(leaf.last[1]) && HEX32.test(leaf.last[2]) &&
        typeof leaf.chunk === 'string' && CAS_REF.test(leaf.chunk))
}

export interface VerifyReplayStepOptions {
  readonly cas: ContentAddressedStore
  readonly proof: ReplayStepProof
  /** The claim's derivation and output: the steps record must be about them. */
  readonly derivation: ComputationResult
  readonly sandboxOptions?: QuickJsSandboxOptions
  /**
   * Most work this verification may do, as the step's ops times the verified log's per-call
   * `maxFuel`; over it, the verdict is `proof-invalid` / `verifier_fuel_exceeded` (no judgment).
   */
  readonly fuelBudget?: number
}

/**
 * Verify one step of a claimer's step commitment: both leaves are in the committed tree, leaf
 * `index` covers exactly the next ops of the derivation in canonical order, and re-executing that
 * chunk from leaf `index - 1`'s state yields leaf `index`'s state root. The first leaf must be the
 * derivation's pre-state and the last its output. Reads only those two leaves, the chunk, the
 * pre-state (and, for the last step, the derivation's op count). Deterministic: a pure function of
 * content-addressed inputs, so every peer reaches the same verdict.
 */
export async function verifyReplayStep(options: VerifyReplayStepOptions): Promise<ReplayStepVerdict> {
  const { cas, proof, derivation, sandboxOptions } = options
  let record: ReplayStepsRecord
  try { record = await readReplaySteps(cas, proof.steps) } catch (error) {
    if (error instanceof MissingDependencyError) throw error
    return { status: 'proof-invalid', reason: 'steps_invalid' }
  }
  if (record.drvRef !== derivation.drvRef || record.outputRef !== derivation.outputRef) return { status: 'proof-invalid', reason: 'steps_not_for_claim' }
  const index = proof.index
  if (!Number.isSafeInteger(index) || index < 1 || index >= record.n) return { status: 'proof-invalid', reason: 'index_invalid' }
  if (!CAS_REF.test(proof.prev.ref) || !CAS_REF.test(proof.cur.ref) ||
      !verifyStepsMerklePath(parseCasRef(proof.prev.ref), index - 1, record.n, proof.prev.path, record.root) ||
      !verifyStepsMerklePath(parseCasRef(proof.cur.ref), index, record.n, proof.cur.path, record.root)) {
    return { status: 'proof-invalid', reason: 'merkle_path_invalid' }
  }
  // From here on, everything is the claimer's committed data: any inconsistency is its fault.
  const prev = await getRecord<ReplayStepLeaf>(cas, proof.prev.ref, 'any')
  const cur = await getRecord<ReplayStepLeaf>(cas, proof.cur.ref, 'any')
  if (!validLeaf(prev, index - 1) || !validLeaf(cur, index)) return { status: 'step-invalid', reason: 'leaf_malformed' }
  const shape = await readReplayDerivationShape(cas, derivation.drvRef)
  if (!shape.openContext || !supportsKernelTransition(decodeLogGenesis(shape.genesisBytes).initialTopics)) return { status: 'proof-invalid', reason: 'context_unsupported' }
  let pre: KernelMaterializedCache
  try { pre = await readReplayState(cas, prev.state) } catch (error) {
    if (error instanceof MissingDependencyError) throw error
    return { status: 'step-invalid', reason: 'pre_state_invalid' }
  }
  if (!supportsKernelTransition(pre.topics)) return { status: 'proof-invalid', reason: 'context_unsupported' }
  if (pre.stateRoot !== prev.stateRoot) return { status: 'step-invalid', reason: 'pre_state_root_mismatch' }
  if (index === 1) {
    const expected = shape.preState ?? await genesisState(cas, shape.genesisBytes, shape.partition, sandboxOptions)
    if (expected.stateRoot !== prev.stateRoot) return { status: 'step-invalid', reason: 'first_leaf_not_pre_state' }
  }
  const chunk = [...await readReplayHistory(cas, cur.chunk!)]
  if (changesHistoryAdmission(chunk)) return { status: 'proof-invalid', reason: 'context_unsupported' }
  if (chunk.length === 0 || chunk.length > MAX_STEP_OPS || cur.count - prev.count !== chunk.length) return { status: 'step-invalid', reason: 'chunk_count_mismatch' }
  if (options.fuelBudget !== undefined && chunk.length * decodeLogGenesis(shape.genesisBytes).limits.maxFuel > options.fuelBudget) {
    return { status: 'proof-invalid', reason: 'verifier_fuel_exceeded' }
  }
  for (let i = 0; i < chunk.length; i++) {
    const key = orderKey(chunk[i]!)
    if (i === 0 ? prev.last !== null && compareKey(prev.last, key) >= 0 : compareInputOrder(chunk[i - 1]!, chunk[i]!) >= 0) return { status: 'step-invalid', reason: 'chunk_out_of_order' }
    if (!await replayHistoryHas(cas, shape.operationsRef, key[2])) return { status: 'step-invalid', reason: 'chunk_op_not_in_derivation' }
  }
  if (compareKey(orderKey(chunk[chunk.length - 1]!), cur.last!) !== 0) return { status: 'step-invalid', reason: 'chunk_last_mismatch' }
  if (index === record.n - 1) {
    const output = await readReplayOutputCut(cas, derivation.outputRef).catch(() => null)
    if (output === null || cur.stateRoot !== output.stateRoot) return { status: 'step-invalid', reason: 'last_leaf_not_output' }
    if (cur.count !== (await readReplayHistoryIndex(cas, shape.operationsRef)).count) return { status: 'step-invalid', reason: 'op_count_mismatch' }
  }
  if (proof.omitted !== undefined) {
    const header = typeof proof.omitted === 'string' ? await replayHistoryHeader(cas, shape.operationsRef, proof.omitted) : null
    if (header === null) return { status: 'proof-invalid', reason: 'omitted_not_in_derivation' }
    const key: [string, string, string] = [header.authorTimestampMs.toString(), header.author, header.opId]
    const inRange = (prev.last === null || compareKey(prev.last, key) < 0) && compareKey(key, cur.last!) < 0
    if (!inRange) return { status: 'proof-invalid', reason: 'omitted_out_of_range' }
    return chunk.some(entry => bytesToHex(entry.opId) === header.opId)
      ? { status: 'proof-invalid', reason: 'omitted_is_present' }
      : { status: 'step-invalid', reason: 'chunk_omits_op' }
  }
  const post = await step(cas, shape.genesisBytes, shape.partition, pre, chunk, sandboxOptions)
  return post.stateRoot === cur.stateRoot
    ? { status: 'step-valid', computedRoot: post.stateRoot }
    : { status: 'step-invalid', reason: 'state_root_mismatch', computedRoot: post.stateRoot }
}
